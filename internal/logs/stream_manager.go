// Package logs provides real-time container log streaming with bounded memory and chronological ordering.
package logs

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"time"

	agentruntime "github.com/primecloud/primecloud-agent/internal/runtime"
)

const (
	// MaxStreamLineBytes caps any single scanned container log line at 128 KB (zero io.ReadAll OOM risk).
	MaxStreamLineBytes = 128 * 1024
	// DefaultStreamReconcileInterval is how often ContainerStreamManager reconciles active container streams.
	DefaultStreamReconcileInterval = 5 * time.Second
	// defaultMultilineFlushDelay flushes accumulated multiline tracebacks if no continuation frame arrives.
	defaultMultilineFlushDelay = 150 * time.Millisecond
	// DefaultContainerMaxLinesPerSec caps sustained per-container log rate so a single runaway container
	// (e.g. tight crash/reconnect exception loop) cannot saturate PostgreSQL or starve other tenants.
	DefaultContainerMaxLinesPerSec = 25.0
	// DefaultContainerBurstLines allows normal startup bursts and full stack traces without throttling.
	DefaultContainerBurstLines = 250.0
	// rateLimitNoticeInterval controls how often a suppressed-lines summary warning is emitted per container.
	rateLimitNoticeInterval = 10 * time.Second
	// sustainedFloodThreshold trips the zero-CPU flood circuit breaker when a container
	// emits this many suppressed lines inside a single rate-limit window.
	sustainedFloodThreshold = 500
	// floodCooldownBase is the initial pause duration when a sustained flood trips the breaker.
	floodCooldownBase = 30 * time.Second
	// floodCooldownMax caps repeated flood pause backoff.
	floodCooldownMax = 60 * time.Second
)

// containerRateLimiter implements a simple per-container token bucket.
type containerRateLimiter struct {
	rate           float64
	burst          float64
	tokens         float64
	lastRefill     time.Time
	suppressed     int
	lastNoticeTime time.Time
}

func newContainerRateLimiter(rate, burst float64) *containerRateLimiter {
	now := time.Now()
	return &containerRateLimiter{
		rate:       rate,
		burst:      burst,
		tokens:     burst,
		lastRefill: now,
	}
}

// Allow consumes one token if available. Returns (allowed, emitNotice, suppressedCount).
func (rl *containerRateLimiter) Allow(now time.Time) (bool, bool, int) {
	elapsed := now.Sub(rl.lastRefill).Seconds()
	if elapsed > 0 {
		rl.tokens += elapsed * rl.rate
		if rl.tokens > rl.burst {
			rl.tokens = rl.burst
		}
		rl.lastRefill = now
	}
	if rl.tokens >= 1.0 {
		rl.tokens -= 1.0
		return true, false, 0
	}
	rl.suppressed++
	if rl.lastNoticeTime.IsZero() || now.Sub(rl.lastNoticeTime) >= rateLimitNoticeInterval {
		count := rl.suppressed
		rl.suppressed = 0
		rl.lastNoticeTime = now
		return false, true, count
	}
	return false, false, 0
}

// ContainerLogsFollower is an optional interface implemented by ContainerRuntime implementations
// that support live Docker ContainerLogs(Follow: true, Timestamps: true, Since: cursor).
type ContainerLogsFollower interface {
	StreamContainerLogs(ctx context.Context, containerID string, since string) (io.ReadCloser, error)
}

type managedStream struct {
	containerID  string
	resourceID   string
	deploymentID string
	resourceType string
	cancel       context.CancelFunc
	done         chan struct{}
}

// ContainerStreamManager manages one bounded streaming goroutine per active PrimeCloud container,
// reconciling newly started and exited containers on a 5-second tick.
type ContainerStreamManager struct {
	rt                agentruntime.ContainerRuntime
	harvester         *Harvester
	reconcileInterval time.Duration
	multilineDelay    time.Duration
	logger            *slog.Logger

	mu             sync.Mutex
	streams        map[string]*managedStream
	harvestedDead  map[string]bool
	wg             sync.WaitGroup
}

// NewContainerStreamManager creates a ContainerStreamManager attached to harvester.
func NewContainerStreamManager(
	rt agentruntime.ContainerRuntime,
	harvester *Harvester,
	reconcileInterval time.Duration,
	logger *slog.Logger,
) *ContainerStreamManager {
	if reconcileInterval <= 0 {
		reconcileInterval = DefaultStreamReconcileInterval
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &ContainerStreamManager{
		rt:                rt,
		harvester:         harvester,
		reconcileInterval: reconcileInterval,
		multilineDelay:    defaultMultilineFlushDelay,
		logger:            logger.With("component", "container_stream_manager"),
		streams:           make(map[string]*managedStream),
		harvestedDead:     make(map[string]bool),
	}
}

// SupportsStreaming returns true when the underlying runtime supports live Follow streaming.
func (m *ContainerStreamManager) SupportsStreaming() bool {
	if m == nil || m.rt == nil {
		return false
	}
	_, ok := m.rt.(ContainerLogsFollower)
	return ok
}

// Start runs the periodic reconciliation loop until ctx is cancelled, then drains all active streams.
func (m *ContainerStreamManager) Start(ctx context.Context) {
	if !m.SupportsStreaming() {
		return
	}

	m.logger.Info("container_stream_manager_started", "reconcile_interval", m.reconcileInterval)
	m.ReconcileOnce(ctx)

	ticker := time.NewTicker(m.reconcileInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			m.StopAll()
			m.logger.Info("container_stream_manager_stopped")
			return
		case <-ticker.C:
			m.ReconcileOnce(ctx)
		}
	}
}

// StopAll cancels all active stream goroutines and waits for them to drain cleanly.
func (m *ContainerStreamManager) StopAll() {
	m.mu.Lock()
	for _, st := range m.streams {
		st.cancel()
	}
	m.mu.Unlock()
	m.wg.Wait()
}

// ActiveStreamCount returns the number of currently tracked container streams.
func (m *ContainerStreamManager) ActiveStreamCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.streams)
}

// ReconcileOnce inspects Docker containers, attaches streams to new running containers,
// harvests exited containers once if not yet drained, and cleans up removed container streams.
func (m *ContainerStreamManager) ReconcileOnce(ctx context.Context) {
	if m == nil || m.rt == nil || m.harvester == nil {
		return
	}
	follower, ok := m.rt.(ContainerLogsFollower)
	if !ok {
		return
	}

	listCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	containers, err := m.rt.ListContainers(listCtx, true)
	cancel()
	if err != nil {
		m.logger.Debug("stream_reconcile_list_failed", "error", err)
		return
	}

	presentIDs := make(map[string]bool, len(containers))
	for _, cnt := range containers {
		presentIDs[cnt.ID] = true

		resourceID, deploymentID, resourceType := ClassifyContainer(cnt)
		if resourceID == "" {
			continue
		}

		isRunning := strings.EqualFold(cnt.State, "running") || strings.EqualFold(cnt.State, "restarting")

		m.mu.Lock()
		_, alreadyStreaming := m.streams[cnt.ID]
		alreadyDeadHarvested := m.harvestedDead[cnt.ID]
		if isRunning {
			delete(m.harvestedDead, cnt.ID)
		}
		m.mu.Unlock()

		if isRunning && !alreadyStreaming {
			m.attachContainer(ctx, follower, cnt.ID, resourceID, deploymentID, resourceType)
		} else if !isRunning && !alreadyStreaming && !alreadyDeadHarvested {
			// Ensure exited/crashed containers that died before a stream attached still have logs captured once
			harvestCtx, hCancel := context.WithTimeout(ctx, 5*time.Second)
			_ = m.harvester.HarvestContainerWithMetadata(harvestCtx, cnt.ID, resourceID, deploymentID, resourceType)
			hCancel()

			m.mu.Lock()
			m.harvestedDead[cnt.ID] = true
			m.mu.Unlock()
		}
	}

	// Cancel streams for containers that no longer exist
	m.mu.Lock()
	for cid, st := range m.streams {
		if !presentIDs[cid] {
			st.cancel()
		}
	}
	for cid := range m.harvestedDead {
		if !presentIDs[cid] {
			delete(m.harvestedDead, cid)
		}
	}
	m.mu.Unlock()
}

func (m *ContainerStreamManager) attachContainer(
	parentCtx context.Context,
	follower ContainerLogsFollower,
	containerID, resourceID, deploymentID, resourceType string,
) {
	streamCtx, cancel := context.WithCancel(parentCtx)
	entry := &managedStream{
		containerID:  containerID,
		resourceID:   resourceID,
		deploymentID: deploymentID,
		resourceType: resourceType,
		cancel:       cancel,
		done:         make(chan struct{}),
	}

	m.mu.Lock()
	if _, exists := m.streams[containerID]; exists {
		m.mu.Unlock()
		cancel()
		return
	}
	m.streams[containerID] = entry
	m.wg.Add(1)
	m.mu.Unlock()

	go func() {
		defer func() {
			close(entry.done)
			m.mu.Lock()
			if cur, ok := m.streams[containerID]; ok && cur == entry {
				delete(m.streams, containerID)
			}
			m.mu.Unlock()
			cancel()
			m.wg.Done()
		}()

		m.runContainerStream(streamCtx, follower, entry)
	}()
}

func (m *ContainerStreamManager) runContainerStream(ctx context.Context, follower ContainerLogsFollower, entry *managedStream) {
	consecutiveFloods := 0
	for {
		floodTripped := m.runContainerStreamSession(ctx, follower, entry, consecutiveFloods)
		if !floodTripped || ctx.Err() != nil {
			return
		}
		consecutiveFloods++
		pause := floodCooldownBase
		if consecutiveFloods >= 2 {
			pause = floodCooldownMax
		}

		// Jump cursor forward over the flood window so dockerd and the agent burn 0% CPU during cooldown.
		m.harvester.updatePendingWatermark(entry.containerID, time.Now().UTC())

		timer := time.NewTimer(pause)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
			// Advance cursor again to right before re-attach so lines produced during the pause are skipped.
			m.harvester.updatePendingWatermark(entry.containerID, time.Now().UTC())
		}
	}
}

func (m *ContainerStreamManager) runContainerStreamSession(
	ctx context.Context,
	follower ContainerLogsFollower,
	entry *managedStream,
	consecutiveFloods int,
) bool {
	sessionCtx, cancelSession := context.WithCancel(ctx)
	defer cancelSession()

	sinceCursor, lastAcked, hasAcked, pendingMax := m.harvester.getContainerCursorState(entry.containerID)
	if consecutiveFloods > 0 {
		// After a flood cooldown, resume strictly from now so we never replay the flood backlog.
		nowTS := time.Now().UTC()
		sinceCursor = nowTS.Format(time.RFC3339Nano)
		if nowTS.After(pendingMax) {
			pendingMax = nowTS
		}
	}

	reader, err := follower.StreamContainerLogs(sessionCtx, entry.containerID, sinceCursor)
	if err != nil {
		if ctx.Err() == nil {
			m.logger.Debug("container_log_stream_open_failed", "container_id", entry.containerID, "error", err)
		}
		return false
	}
	defer reader.Close()

	// Ensure reader unblocks immediately when sessionCtx is cancelled
	go func() {
		<-sessionCtx.Done()
		_ = reader.Close()
	}()

	var watermarkMu sync.Mutex
	newMaxSeen := lastAcked
	if pendingMax.After(newMaxSeen) {
		newMaxSeen = pendingMax
	}
	limiter := newContainerRateLimiter(DefaultContainerMaxLinesPerSec, DefaultContainerBurstLines)
	floodTripped := false

	emitItems := func(items []LogItem) {
		if len(items) == 0 || floodTripped {
			return
		}
		aggregated := AggregateMultilineItems(items)
		now := time.Now()
		watermarkMu.Lock()
		for _, item := range aggregated {
			if item.Timestamp != nil {
				if hasAcked && !item.Timestamp.After(lastAcked) {
					continue
				}
				if !pendingMax.IsZero() && !item.Timestamp.After(pendingMax) {
					continue
				}
				if item.Timestamp.After(newMaxSeen) {
					newMaxSeen = *item.Timestamp
				}
			}
			allowed, emitNotice, suppressedCount := limiter.Allow(now)
			if !allowed {
				if emitNotice || limiter.suppressed >= sustainedFloodThreshold {
					totalSuppressed := suppressedCount
					if totalSuppressed == 0 {
						totalSuppressed = limiter.suppressed
						limiter.suppressed = 0
					}
					noticeTS := now.UTC()
					if totalSuppressed >= sustainedFloodThreshold {
						nextPause := floodCooldownBase
						if consecutiveFloods >= 1 {
							nextPause = floodCooldownMax
						}
						m.harvester.EnqueueLog(LogItem{
							ResourceID:   entry.resourceID,
							ContainerID:  entry.containerID,
							DeploymentID: entry.deploymentID,
							ResourceType: entry.resourceType,
							Stream:       StreamSystem,
							Severity:     SeverityWarn,
							Message:      fmt.Sprintf("[PrimeCloud] Sustained log flood detected (suppressed %d lines) — pausing container log stream for %s to protect node performance.", totalSuppressed, nextPause),
							Timestamp:    &noticeTS,
						})
						floodTripped = true
						cancelSession()
						break
					}
					m.harvester.EnqueueLog(LogItem{
						ResourceID:   entry.resourceID,
						ContainerID:  entry.containerID,
						DeploymentID: entry.deploymentID,
						ResourceType: entry.resourceType,
						Stream:       StreamSystem,
						Severity:     SeverityWarn,
						Message:      fmt.Sprintf("[PrimeCloud] Container log rate limit exceeded (%.0f lines/s) — suppressed %d noisy log lines.", DefaultContainerMaxLinesPerSec, totalSuppressed),
						Timestamp:    &noticeTS,
					})
				}
				continue
			}
			item.ResourceID = entry.resourceID
			item.ContainerID = entry.containerID
			if entry.deploymentID != "" {
				item.DeploymentID = entry.deploymentID
			}
			if entry.resourceType != "" {
				item.ResourceType = entry.resourceType
			}
			m.harvester.EnqueueLog(item)
		}
		curMax := newMaxSeen
		watermarkMu.Unlock()

		if !curMax.IsZero() {
			m.harvester.updatePendingWatermark(entry.containerID, curMax)
		}
	}

	// Accumulate lines with a short flush timer so multiline tracebacks are grouped without stalling live logs.
	lineCh := make(chan LogItem, 128)
	readDone := make(chan struct{})

	go func() {
		defer close(readDone)
		defer close(lineCh)
		_ = StreamDemuxDockerLogs(reader, StreamStdout, func(item LogItem) {
			select {
			case lineCh <- item:
			case <-sessionCtx.Done():
			}
		})
	}()

	var pending []LogItem
	var flushTimer *time.Timer
	var flushC <-chan time.Time

	resetTimer := func() {
		if flushTimer == nil {
			flushTimer = time.NewTimer(m.multilineDelay)
		} else {
			if !flushTimer.Stop() {
				select {
				case <-flushTimer.C:
				default:
				}
			}
			flushTimer.Reset(m.multilineDelay)
		}
		flushC = flushTimer.C
	}

	flushPending := func() {
		if len(pending) > 0 {
			emitItems(pending)
			pending = pending[:0]
		}
		flushC = nil
	}

	for {
		select {
		case item, ok := <-lineCh:
			if !ok {
				if flushTimer != nil {
					flushTimer.Stop()
				}
				flushPending()
				return floodTripped
			}
			pending = append(pending, item)
			// Flush immediately if we accumulated a large batch of lines, or wait briefly for traceback continuations
			if len(pending) >= 64 {
				flushPending()
				if floodTripped {
					if flushTimer != nil {
						flushTimer.Stop()
					}
					return true
				}
			} else {
				resetTimer()
			}
		case <-flushC:
			flushPending()
			if floodTripped {
				return true
			}
		case <-sessionCtx.Done():
			if flushTimer != nil {
				flushTimer.Stop()
			}
			if floodTripped {
				return true
			}
			// Drain any already-buffered lines without blocking
			for {
				select {
				case item, ok := <-lineCh:
					if !ok {
						flushPending()
						return false
					}
					pending = append(pending, item)
				default:
					flushPending()
					return false
				}
			}
		}
	}
}

// StreamDemuxDockerLogs reads a Docker multiplexed stdout/stderr stream (or plain text fallback)
// incrementally with a strictly bounded 128 KB line buffer (zero io.ReadAll OOM risk) and
// preserves exact chronological interleaving between stdout and stderr frames.
func StreamDemuxDockerLogs(reader io.Reader, fallbackStream string, onItem func(LogItem)) error {
	if reader == nil || onItem == nil {
		return nil
	}

	br := bufio.NewReaderSize(reader, 32*1024)
	header, err := br.Peek(8)
	if err != nil && len(header) == 0 {
		if err == io.EOF {
			return nil
		}
		return err
	}

	isDockerMux := len(header) == 8 &&
		(header[0] == 0 || header[0] == 1 || header[0] == 2) &&
		header[1] == 0 && header[2] == 0 && header[3] == 0 &&
		binary.BigEndian.Uint32(header[4:8]) <= 16*1024*1024

	if !isDockerMux {
		return scanPlainLogStream(br, NormalizeStream(fallbackStream), onItem)
	}

	partials := map[string]string{
		StreamStdout: "",
		StreamStderr: "",
	}
	emitRawLine := func(streamName, rawLine string) {
		if item, ok := ParseLogLine(rawLine, streamName, time.Now().UTC()); ok {
			onItem(item)
		}
	}

	var hdr [8]byte
	chunkBuf := make([]byte, 32*1024)

	for {
		_, err := io.ReadFull(br, hdr[:])
		if err != nil {
			// Flush any partial trailing lines on EOF
			for sName, p := range partials {
				if strings.TrimSpace(p) != "" {
					emitRawLine(sName, p)
				}
			}
			if err == io.EOF || err == io.ErrUnexpectedEOF {
				return nil
			}
			return err
		}

		// Validate header; if invalid mid-stream, flush partials and stop
		if (hdr[0] != 0 && hdr[0] != 1 && hdr[0] != 2) || hdr[1] != 0 || hdr[2] != 0 || hdr[3] != 0 {
			for sName, p := range partials {
				if strings.TrimSpace(p) != "" {
					emitRawLine(sName, p)
				}
			}
			return nil
		}

		streamName := StreamStdout
		if hdr[0] == 2 {
			streamName = StreamStderr
		}
		remaining := int64(binary.BigEndian.Uint32(hdr[4:8]))

		for remaining > 0 {
			toRead := int64(len(chunkBuf))
			if remaining < toRead {
				toRead = remaining
			}
			n, rErr := io.ReadFull(br, chunkBuf[:toRead])
			if n > 0 {
				remaining -= int64(n)
				feedBoundedLines(streamName, string(chunkBuf[:n]), partials, emitRawLine)
			}
			if rErr != nil {
				for sName, p := range partials {
					if strings.TrimSpace(p) != "" {
						emitRawLine(sName, p)
					}
				}
				if rErr == io.EOF || rErr == io.ErrUnexpectedEOF {
					return nil
				}
				return rErr
			}
		}
	}
}

func feedBoundedLines(streamName, data string, partials map[string]string, emit func(streamName, rawLine string)) {
	cur := partials[streamName] + data
	for {
		idx := strings.IndexByte(cur, '\n')
		if idx == -1 {
			if len(cur) > MaxStreamLineBytes {
				// Emit oversized partial chunk immediately to bound memory strictly at 128 KB
				emit(streamName, cur[:MaxStreamLineBytes])
				cur = cur[MaxStreamLineBytes:]
			}
			partials[streamName] = cur
			return
		}
		line := cur[:idx]
		if len(line) > MaxStreamLineBytes {
			line = line[:MaxStreamLineBytes]
		}
		emit(streamName, line)
		cur = cur[idx+1:]
	}
}

func scanPlainLogStream(r io.Reader, streamName string, onItem func(LogItem)) error {
	scanner := bufio.NewScanner(r)
	buf := make([]byte, 8*1024)
	scanner.Buffer(buf, MaxStreamLineBytes)
	for scanner.Scan() {
		if item, ok := ParseLogLine(scanner.Text(), streamName, time.Now().UTC()); ok {
			onItem(item)
		}
	}
	return scanner.Err()
}
