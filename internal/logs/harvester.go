// Package logs provides continuous container log harvesting, secret redaction, and batch ingestion.
package logs

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	agentruntime "github.com/primecloud/primecloud-agent/internal/runtime"
)

var (
	// Secret redaction regex patterns matching API keys, tokens, passwords, private keys (SEC-OBS-07)
	secretPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)(api[_-]?key|secret|password|passwd|token|auth|bearer)\s*[:=]\s*["']?([^\s"']+)["']?`),
		regexp.MustCompile(`-----BEGIN [A-Z ]+ PRIVATE KEY-----[\s\S]*?-----END [A-Z ]+ PRIVATE KEY-----`),
		regexp.MustCompile(`sk_test_[0-9a-zA-Z]{24,}`),
		regexp.MustCompile(`sk_live_[0-9a-zA-Z]{24,}`),
		regexp.MustCompile(`ey[A-Za-z0-9-_=]+\.[A-Za-z0-9-_=]+\.[A-Za-z0-9-_.+/=]*`),
		regexp.MustCompile(`(?i)bearer\s+[A-Za-z0-9\-\._~\+\/]+=*`),
	}
)

// Allowed enums and limits matching Control Plane schema and models
const (
	MaxBatchSize                = 500
	DefaultBatchSize            = 250
	DefaultFlushInterval        = 250 * time.Millisecond
	DefaultFlushThreshold       = 200
	DefaultMaxConcurrentFlushes = 4
	MaxBufferLimit              = 10000
	MaxMessageLength            = 65536

	SeverityDebug = "DEBUG"
	SeverityInfo  = "INFO"
	SeverityWarn  = "WARN"
	SeverityError = "ERROR"
	SeverityFatal = "FATAL"

	StreamStdout = "stdout"
	StreamStderr = "stderr"
	StreamSystem = "system"
	StreamAccess = "access"

	ResourceTypeApplication = "application"
	ResourceTypeBuild       = "build"
	ResourceTypeDeployment  = "deployment"
	ResourceTypeDatabase    = "database"
	ResourceTypeIngress     = "ingress"
)

// LogItem represents a single redacted log record matching the canonical Control Plane schema.
type LogItem struct {
	ResourceType   string                 `json:"resource_type"`
	ResourceID     string                 `json:"resource_id"`
	DeploymentID   string                 `json:"deployment_id,omitempty"`
	ContainerID    string                 `json:"container_id,omitempty"`
	Stream         string                 `json:"stream"`
	Severity       string                 `json:"severity"`
	Message        string                 `json:"message"`
	StructuredData map[string]interface{} `json:"structured_data,omitempty"`
	Timestamp      *time.Time             `json:"timestamp,omitempty"`
}

// LogBatchPayload represents batch request payload to Control Plane log ingestion API.
type LogBatchPayload struct {
	AccountID string    `json:"account_id,omitempty"`
	Logs      []LogItem `json:"logs"`
}

// LogIngestResponse represents acknowledgment from Control Plane.
type LogIngestResponse struct {
	AcceptedCount  int    `json:"accepted_count"`
	IdempotencyKey string `json:"idempotency_key,omitempty"`
	Status         string `json:"status"`
	Message        string `json:"message"`
}

// BatchWithKey pairs a batch of log items with a stable idempotency key for reliable retries.
type BatchWithKey struct {
	Key           string               `json:"key"`
	Logs          []LogItem            `json:"logs"`
	MaxTimestamps map[string]time.Time `json:"max_timestamps,omitempty"`
}

// GenerateUUIDv4 generates a compliant RFC 4122 v4 UUID string.
func GenerateUUIDv4() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40 // Version 4
	b[8] = (b[8] & 0x3f) | 0x80 // Variant 10
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

type permanentRejectionError struct {
	statusCode int
	body       string
}

func (e *permanentRejectionError) Error() string {
	return fmt.Sprintf("permanent log ingestion rejection (status %d): %s", e.statusCode, e.body)
}

// Harvester tails application containers and streams redacted logs.
type Harvester struct {
	mu                   sync.Mutex
	rt                   agentruntime.ContainerRuntime
	controlPlaneURL      string
	agentKey             string
	nodeID               string
	httpClient           *http.Client
	logger               *slog.Logger
	batchSize            int
	batchInterval        time.Duration
	flushInterval        time.Duration
	flushThreshold       int
	maxConcurrentFlushes int
	enableGzip           bool
	flushWakeCh          chan struct{}
	buffer               []LogItem
	inflight             *BatchWithKey // Pending batch awaiting acknowledgment or retry
	maxBuffer            int
	containerCursors     map[string]time.Time
	pendingWatermarks    map[string]time.Time
	cursorStore          CursorStore
	caddyTailer          *CaddyLogTailer
	streamMgr            *ContainerStreamManager
	lastDropWarnAt       time.Time
	droppedSinceWarn     int
}

// NewHarvester constructs a Harvester instance.
func NewHarvester(
	rt agentruntime.ContainerRuntime,
	controlPlaneURL string,
	batchSize int,
	batchInterval time.Duration,
	logger *slog.Logger,
) *Harvester {
	return NewHarvesterWithAuth(rt, controlPlaneURL, "", "", batchSize, batchInterval, logger)
}

// NewHarvesterWithAuth constructs a Harvester instance with authentication parameters.
func NewHarvesterWithAuth(
	rt agentruntime.ContainerRuntime,
	controlPlaneURL string,
	agentKey string,
	nodeID string,
	batchSize int,
	batchInterval time.Duration,
	logger *slog.Logger,
) *Harvester {
	if batchSize <= 0 || batchSize > MaxBatchSize {
		batchSize = DefaultBatchSize
	}
	if batchInterval <= 0 {
		batchInterval = 5 * time.Second
	}
	if logger == nil {
		logger = slog.Default()
	}

	cleanURL := strings.TrimRight(controlPlaneURL, "/")
	if cleanURL != "" {
		if strings.HasSuffix(cleanURL, ":50051") {
			cleanURL = strings.TrimSuffix(cleanURL, ":50051") + ":8000"
		}
		if !strings.HasPrefix(cleanURL, "http://") && !strings.HasPrefix(cleanURL, "https://") {
			cleanURL = "http://" + cleanURL
		}
	}

	cursorPath := os.Getenv("PRIMECLOUD_LOG_CURSOR_FILE")
	if cursorPath == "" {
		cursorPath = "/var/lib/primecloud/log_cursors.json"
	}
	store := NewFileCursorStore(cursorPath, DefaultMaxCursorEntries, logger)
	_ = store.Load()

	accessLogPath := os.Getenv("PRIMECLOUD_CADDY_ACCESS_LOG")
	if accessLogPath == "" {
		accessLogPath = "/var/log/primecloud/caddy-access.log"
	}
	tailer := NewCaddyLogTailer(accessLogPath, nil, logger)
	tailer.SetCursorStore(store)

	h := &Harvester{
		rt:                   rt,
		controlPlaneURL:      cleanURL,
		agentKey:             agentKey,
		nodeID:               nodeID,
		httpClient:           &http.Client{Timeout: 15 * time.Second},
		batchSize:            batchSize,
		batchInterval:        batchInterval,
		flushInterval:        DefaultFlushInterval,
		flushThreshold:       DefaultFlushThreshold,
		maxConcurrentFlushes: DefaultMaxConcurrentFlushes,
		enableGzip:           true,
		flushWakeCh:          make(chan struct{}, 1),
		buffer:               make([]LogItem, 0, batchSize),
		maxBuffer:            MaxBufferLimit,
		containerCursors:     make(map[string]time.Time),
		pendingWatermarks:    make(map[string]time.Time),
		cursorStore:          store,
		caddyTailer:          tailer,
		logger:               logger.With("component", "log_harvester"),
	}
	h.streamMgr = NewContainerStreamManager(rt, h, DefaultStreamReconcileInterval, logger)
	return h
}

// SetCursorStore configures an explicit cursor checkpoint store (e.g. for testing).
func (h *Harvester) SetCursorStore(store CursorStore) {
	h.mu.Lock()
	h.cursorStore = store
	tailer := h.caddyTailer
	h.mu.Unlock()

	if tailer != nil {
		if offsetStore, ok := store.(FileOffsetStore); ok {
			tailer.SetCursorStore(offsetStore)
		}
	}
}

// SetCaddyTailer configures an explicit Caddy log tailer (e.g. for testing).
func (h *Harvester) SetCaddyTailer(tailer *CaddyLogTailer) {
	h.mu.Lock()
	h.caddyTailer = tailer
	store := h.cursorStore
	h.mu.Unlock()

	if tailer != nil && store != nil {
		if offsetStore, ok := store.(FileOffsetStore); ok {
			tailer.SetCursorStore(offsetStore)
		}
	}
}

// SetGzipEnabled toggles gzip compression on HTTP log batch transmission.
func (h *Harvester) SetGzipEnabled(enabled bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.enableGzip = enabled
}

// UpdateDomainMapping thread-safely maps an ingress domain host to a canonical application ResourceID.
func (h *Harvester) UpdateDomainMapping(host, resourceID string) {
	h.mu.Lock()
	tailer := h.caddyTailer
	h.mu.Unlock()
	if tailer != nil {
		tailer.UpdateDomainMapping(host, resourceID)
	}
}

// RemoveDomainMapping removes a domain mapping from the Caddy log tailer.
func (h *Harvester) RemoveDomainMapping(host string) {
	h.mu.Lock()
	tailer := h.caddyTailer
	h.mu.Unlock()
	if tailer != nil {
		tailer.RemoveDomainMapping(host)
	}
}

// EmitDeployLog enqueues a structured deployment-stage system log correlated to deploymentID.
func (h *Harvester) EmitDeployLog(
	appID, deploymentID, containerID, stage, severity, message string,
	extra map[string]interface{},
) {
	if h == nil || strings.TrimSpace(message) == "" {
		return
	}
	now := time.Now().UTC()
	data := map[string]interface{}{
		"stage": stage,
	}
	for k, v := range extra {
		data[k] = v
	}
	resID := appID
	if resID == "" {
		resID = deploymentID
	}
	h.EnqueueLog(LogItem{
		ResourceType:   ResourceTypeDeployment,
		ResourceID:     resID,
		DeploymentID:   deploymentID,
		ContainerID:    containerID,
		Stream:         StreamSystem,
		Severity:       NormalizeSeverity(severity),
		Message:        message,
		StructuredData: data,
		Timestamp:      &now,
	})
}

// FlushContainerNow immediately harvests logs from containerID and flushes buffered logs
// to the Control Plane (e.g. before removing a crashed container during deploy_application).
func (h *Harvester) FlushContainerNow(ctx context.Context, containerID, resourceID, deploymentID, resourceType string) error {
	if h == nil {
		return nil
	}
	if containerID != "" && h.rt != nil {
		harvestCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		_ = h.HarvestContainerWithMetadata(harvestCtx, containerID, resourceID, deploymentID, resourceType)
		cancel()
	}
	if h.controlPlaneURL == "" {
		return nil
	}
	flushCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	return h.DrainBatches(flushCtx)
}

// RedactSecrets applies regex masking to sensitive log content including DB/cache connection URLs.
func RedactSecrets(msg string) string {
	// First redact credentials in connection URLs (postgres, mysql, mongodb, redis, rediss, valkey)
	redacted := connectionURLSecretPattern.ReplaceAllString(msg, "${1}[REDACTED]:[REDACTED_SECRET]@")
	for _, pattern := range secretPatterns {
		redacted = pattern.ReplaceAllStringFunc(redacted, func(match string) string {
			if strings.Contains(match, "PRIVATE KEY") {
				return "[REDACTED_PRIVATE_KEY]"
			}
			parts := strings.SplitN(match, "=", 2)
			if len(parts) == 2 {
				return parts[0] + "=[REDACTED_SECRET]"
			}
			partsCol := strings.SplitN(match, ":", 2)
			if len(partsCol) == 2 {
				return partsCol[0] + ":[REDACTED_SECRET]"
			}
			return "[REDACTED_SECRET]"
		})
	}
	return redacted
}

// NormalizeSeverity maps arbitrary string levels to allowed enums.
func NormalizeSeverity(sev string) string {
	switch strings.ToUpper(strings.TrimSpace(sev)) {
	case "DEBUG", "TRACE":
		return SeverityDebug
	case "INFO", "NOTICE":
		return SeverityInfo
	case "WARN", "WARNING":
		return SeverityWarn
	case "ERROR", "ERR", "ERRO":
		return SeverityError
	case "FATAL", "CRITICAL", "CRIT", "PANIC", "EMERG", "ALERT":
		return SeverityFatal
	default:
		return SeverityInfo
	}
}

// NormalizeStream maps stream names to allowed enums.
func NormalizeStream(stream string) string {
	switch strings.ToLower(strings.TrimSpace(stream)) {
	case "stdout":
		return StreamStdout
	case "stderr":
		return StreamStderr
	case "system":
		return StreamSystem
	case "access":
		return StreamAccess
	default:
		return StreamStdout
	}
}

// EnqueueLog adds a log item to the backpressure-controlled batch buffer.
func (h *Harvester) EnqueueLog(item LogItem) {
	// Reject log records whose primary message is empty or whitespace-only
	if strings.TrimSpace(item.Message) == "" {
		return
	}

	// Redact message secrets and structured data recursively
	item.Message = RedactSecrets(item.Message)
	if len(item.Message) > MaxMessageLength {
		item.Message = item.Message[:MaxMessageLength]
	}
	if item.StructuredData != nil {
		item.StructuredData = RedactStructuredData(item.StructuredData)
	}

	// Normalize defaults
	if item.ResourceType == "" {
		item.ResourceType = ResourceTypeApplication
	}
	item.Stream = NormalizeStream(item.Stream)
	item.Severity = NormalizeSeverity(item.Severity)

	h.mu.Lock()
	// Backpressure: drop oldest logs if buffer exceeds max limit (rate-limit warning)
	if len(h.buffer) >= h.maxBuffer {
		h.buffer = h.buffer[1:]
		h.droppedSinceWarn++
		now := time.Now()
		if h.lastDropWarnAt.IsZero() || now.Sub(h.lastDropWarnAt) >= 10*time.Second {
			h.logger.Warn("log_buffer_backpressure_drop_oldest", "dropped_count", h.droppedSinceWarn, "buffer_limit", h.maxBuffer)
			h.droppedSinceWarn = 0
			h.lastDropWarnAt = now
		}
	}

	h.buffer = append(h.buffer, item)
	shouldWake := h.flushThreshold > 0 && len(h.buffer) >= h.flushThreshold
	h.mu.Unlock()

	if shouldWake && h.flushWakeCh != nil {
		select {
		case h.flushWakeCh <- struct{}{}:
		default:
		}
	}
}

// ContainerLogsSinceReader is an optional interface that a ContainerRuntime can implement
// to support incremental log fetching starting from an RFC3339 timestamp cursor.
type ContainerLogsSinceReader interface {
	GetContainerLogsSince(ctx context.Context, containerID string, since string) (io.ReadCloser, error)
}

// DemuxDockerLogStream separates multiplexed Docker stdout and stderr streams with bounded memory
// (128 KB max line buffer, zero io.ReadAll OOM risk), preserves chronological interleaving,
// strips ANSI codes, parses structured JSON logs, infers smart severity, and aggregates tracebacks.
func DemuxDockerLogStream(reader io.Reader, fallbackStream string) ([]LogItem, error) {
	var items []LogItem
	err := StreamDemuxDockerLogs(reader, fallbackStream, func(item LogItem) {
		items = append(items, item)
	})
	if err != nil {
		return nil, err
	}
	return AggregateMultilineItems(items), nil
}

// Flush transmits a single buffered batch to the Control Plane using sender-scoped idempotency.
// Retries of the same batch NEVER generate a new Idempotency-Key.
func (h *Harvester) Flush(ctx context.Context) error {
	h.mu.Lock()

	// If there is an existing inflight batch that previously failed, prioritize sending it with its original key
	var currentBatch BatchWithKey
	if h.inflight != nil {
		currentBatch = *h.inflight
	} else {
		if len(h.buffer) == 0 {
			h.mu.Unlock()
			return nil
		}

		count := h.batchSize
		if count > len(h.buffer) {
			count = len(h.buffer)
		}

		toSend := make([]LogItem, count)
		copy(toSend, h.buffer[:count])
		h.buffer = h.buffer[count:]

		maxTimestamps := computeSafeBatchWatermarks(toSend, h.buffer)
		currentBatch = BatchWithKey{
			Key:           GenerateUUIDv4(),
			Logs:          toSend,
			MaxTimestamps: maxTimestamps,
		}
		h.inflight = &currentBatch
	}
	h.mu.Unlock()

	// Transmit batch with stable key
	err := h.transmitBatch(ctx, &currentBatch)
	if err != nil {
		var permErr *permanentRejectionError
		if errors.As(err, &permErr) {
			h.mu.Lock()
			h.inflight = nil
			h.mu.Unlock()
		}
		return err
	}

	// On success, advance and commit durable checkpoints ONLY upon verified Control Plane acceptance
	if h.cursorStore != nil && len(currentBatch.MaxTimestamps) > 0 {
		_ = h.cursorStore.Commit(currentBatch.MaxTimestamps)
	}

	// On success, clear inflight batch and update in-memory high-water marks
	h.mu.Lock()
	for cid, ts := range currentBatch.MaxTimestamps {
		if cur, ok := h.containerCursors[cid]; !ok || ts.After(cur) {
			h.containerCursors[cid] = ts
		}
	}
	h.inflight = nil
	h.mu.Unlock()

	h.logger.Debug("logs_flushed_successfully", "count", len(currentBatch.Logs))
	return nil
}

// DrainBatches drains queued logs in up to maxConcurrentFlushes (default 4) concurrent batches.
func (h *Harvester) DrainBatches(ctx context.Context) error {
	// First retry any previously failed inflight batch sequentially to preserve its Idempotency-Key
	h.mu.Lock()
	hasInflight := h.inflight != nil
	concurrency := h.maxConcurrentFlushes
	if concurrency <= 0 {
		concurrency = DefaultMaxConcurrentFlushes
	}
	h.mu.Unlock()

	if hasInflight {
		if err := h.Flush(ctx); err != nil {
			return err
		}
	}

	// Pop up to `concurrency` batches from the buffer
	h.mu.Lock()
	if len(h.buffer) == 0 {
		h.mu.Unlock()
		return nil
	}

	batches := make([]BatchWithKey, 0, concurrency)
	for i := 0; i < concurrency && len(h.buffer) > 0; i++ {
		count := h.batchSize
		if count > len(h.buffer) {
			count = len(h.buffer)
		}
		chunk := make([]LogItem, count)
		copy(chunk, h.buffer[:count])
		h.buffer = h.buffer[count:]
		batches = append(batches, BatchWithKey{
			Key:  GenerateUUIDv4(),
			Logs: chunk,
		})
	}
	h.mu.Unlock()

	if len(batches) == 1 {
		// Fast path: single batch
		h.mu.Lock()
		batches[0].MaxTimestamps = computeSafeBatchWatermarks(batches[0].Logs, h.buffer)
		h.inflight = &batches[0]
		h.mu.Unlock()
		return h.Flush(ctx)
	}

	type batchResult struct {
		batch BatchWithKey
		err   error
	}
	results := make([]batchResult, len(batches))
	var wg sync.WaitGroup
	for i := range batches {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			err := h.transmitBatch(ctx, &batches[idx])
			results[idx] = batchResult{batch: batches[idx], err: err}
		}(i)
	}
	wg.Wait()

	var firstErr error
	var succeededLogs []LogItem
	var failedTransient []BatchWithKey

	for _, res := range results {
		if res.err == nil {
			succeededLogs = append(succeededLogs, res.batch.Logs...)
			continue
		}
		if firstErr == nil {
			firstErr = res.err
		}
		var permErr *permanentRejectionError
		if errors.As(res.err, &permErr) {
			// Permanent rejection: drop poisoned batch
			continue
		}
		failedTransient = append(failedTransient, res.batch)
	}

	// Re-queue transient failures and compute safe cursor watermarks excluding remaining/failed items
	h.mu.Lock()
	var unsent []LogItem
	if len(failedTransient) > 0 {
		// Keep first transient batch as inflight (preserving its stable Idempotency-Key),
		// and prepend any remaining transient batches back to buffer.
		if h.inflight == nil {
			firstFailed := failedTransient[0]
			h.inflight = &firstFailed
			failedTransient = failedTransient[1:]
		}
		if len(failedTransient) > 0 {
			var requeue []LogItem
			for _, fb := range failedTransient {
				requeue = append(requeue, fb.Logs...)
			}
			h.buffer = append(requeue, h.buffer...)
		}
	}
	if h.inflight != nil {
		unsent = append(unsent, h.inflight.Logs...)
	}
	unsent = append(unsent, h.buffer...)
	safeWatermarks := computeSafeBatchWatermarks(succeededLogs, unsent)
	for cid, ts := range safeWatermarks {
		if cur, ok := h.containerCursors[cid]; !ok || ts.After(cur) {
			h.containerCursors[cid] = ts
		}
	}
	h.mu.Unlock()

	if h.cursorStore != nil && len(safeWatermarks) > 0 {
		_ = h.cursorStore.Commit(safeWatermarks)
	}

	return firstErr
}

// computeSafeBatchWatermarks computes per-container max timestamps from sent items,
// never advancing past any remaining unsent item's earliest timestamp for that container.
func computeSafeBatchWatermarks(sent []LogItem, remaining []LogItem) map[string]time.Time {
	maxTimestamps := make(map[string]time.Time)
	remainingEarliest := make(map[string]time.Time)
	for _, item := range remaining {
		if item.ContainerID != "" && item.Timestamp != nil {
			if cur, ok := remainingEarliest[item.ContainerID]; !ok || item.Timestamp.Before(cur) {
				remainingEarliest[item.ContainerID] = *item.Timestamp
			}
		}
	}

	for _, item := range sent {
		if item.ContainerID != "" && item.Timestamp != nil {
			if earliest, hasRemaining := remainingEarliest[item.ContainerID]; hasRemaining {
				if !item.Timestamp.Before(earliest) {
					continue
				}
			}
			if cur, ok := maxTimestamps[item.ContainerID]; !ok || item.Timestamp.After(cur) {
				maxTimestamps[item.ContainerID] = *item.Timestamp
			}
		}
	}
	return maxTimestamps
}

// transmitBatch performs the HTTP POST to /v1/monitoring/ingest/logs (with optional gzip compression).
func (h *Harvester) transmitBatch(ctx context.Context, batch *BatchWithKey) error {
	payload := LogBatchPayload{Logs: batch.Logs}
	data, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("failed to marshal log payload: %w", err)
	}

	h.mu.Lock()
	useGzip := h.enableGzip
	h.mu.Unlock()

	var reqBody io.Reader
	if useGzip {
		var gzBuf bytes.Buffer
		gzw := gzip.NewWriter(&gzBuf)
		if _, err := gzw.Write(data); err != nil {
			_ = gzw.Close()
			return fmt.Errorf("failed to gzip log payload: %w", err)
		}
		if err := gzw.Close(); err != nil {
			return fmt.Errorf("failed to finalize gzip log payload: %w", err)
		}
		reqBody = bytes.NewReader(gzBuf.Bytes())
	} else {
		reqBody = bytes.NewReader(data)
	}

	url := fmt.Sprintf("%s/v1/monitoring/ingest/logs", h.controlPlaneURL)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, reqBody)
	if err != nil {
		return fmt.Errorf("failed to create request: %w", err)
	}

	req.Header.Set("Content-Type", "application/json")
	if useGzip {
		req.Header.Set("Content-Encoding", "gzip")
	}
	req.Header.Set("Idempotency-Key", batch.Key)

	if h.agentKey != "" {
		req.Header.Set("X-Agent-Key", h.agentKey)
	}
	if h.nodeID != "" {
		senderID := h.nodeID
		if !strings.HasPrefix(senderID, "agent:") {
			senderID = "agent:" + senderID
		}
		req.Header.Set("X-Sender-Identity", senderID)
	}

	resp, err := h.httpClient.Do(req)
	if err != nil {
		// Network timeout / connection error: keep inflight batch with stable key for next retry
		return fmt.Errorf("control plane log ingestion unreachable: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusAccepted || resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusMultiStatus {
		return nil
	}

	// Permanent failures (401/403 auth errors, 400/422 validation, 404 unmapped resource, 409 conflict):
	// Drop the rejected batch to avoid permanently stalling the ingestion queue.
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden ||
		resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusUnprocessableEntity ||
		resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusConflict {
		bodyBytes, _ := io.ReadAll(resp.Body)
		return &permanentRejectionError{
			statusCode: resp.StatusCode,
			body:       string(bodyBytes),
		}
	}

	// Transient server error (500, 502, 503, 504, 429): retain inflight batch with same key
	bodyBytes, _ := io.ReadAll(resp.Body)
	return fmt.Errorf("transient log ingestion failure (status %d): %s", resp.StatusCode, string(bodyBytes))
}

func (h *Harvester) getContainerCursorState(containerID string) (since string, lastAcked time.Time, hasAcked bool, pendingMax time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()

	if h.cursorStore != nil {
		lastAcked, hasAcked = h.cursorStore.Get(containerID)
	}
	if !hasAcked {
		lastAcked, hasAcked = h.containerCursors[containerID]
	}
	pendingMax = h.pendingWatermarks[containerID]
	if hasAcked && !lastAcked.IsZero() {
		since = lastAcked.UTC().Format(time.RFC3339Nano)
	}
	return since, lastAcked, hasAcked, pendingMax
}

func (h *Harvester) updatePendingWatermark(containerID string, ts time.Time) {
	if containerID == "" || ts.IsZero() {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if cur, ok := h.pendingWatermarks[containerID]; !ok || ts.After(cur) {
		h.pendingWatermarks[containerID] = ts
	}
	if cur, ok := h.containerCursors[containerID]; !ok || ts.After(cur) {
		h.containerCursors[containerID] = ts
	}
}

// HarvestContainer pulls and demultiplexes logs for a container and enqueues them.
func (h *Harvester) HarvestContainer(ctx context.Context, containerID, resourceID string) error {
	return h.HarvestContainerWithMetadata(ctx, containerID, resourceID, "", ResourceTypeApplication)
}

// HarvestContainerWithMetadata pulls and demultiplexes logs for a container with explicit deployment and resource type context.
func (h *Harvester) HarvestContainerWithMetadata(ctx context.Context, containerID, resourceID, deploymentID, resourceType string) error {
	if h.rt == nil {
		return nil
	}

	since, lastAcked, hasAcked, pendingMax := h.getContainerCursorState(containerID)

	var reader io.ReadCloser
	var err error
	if sinceReader, ok := h.rt.(ContainerLogsSinceReader); ok && hasAcked && since != "" {
		reader, err = sinceReader.GetContainerLogsSince(ctx, containerID, since)
	} else {
		reader, err = h.rt.GetContainerLogs(ctx, containerID)
	}
	if err != nil {
		return err
	}
	defer reader.Close()

	items, err := DemuxDockerLogStream(reader, StreamStdout)
	if err != nil {
		return err
	}

	var newMaxSeen time.Time
	if hasAcked {
		newMaxSeen = lastAcked
	}
	if pendingMax.After(newMaxSeen) {
		newMaxSeen = pendingMax
	}

	for _, item := range items {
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
		item.ResourceID = resourceID
		item.ContainerID = containerID
		if deploymentID != "" {
			item.DeploymentID = deploymentID
		}
		if resourceType != "" {
			item.ResourceType = resourceType
		}
		h.EnqueueLog(item)
	}

	if !newMaxSeen.IsZero() {
		h.updatePendingWatermark(containerID, newMaxSeen)
	}

	return nil
}

// HarvestIngressStream parses Caddy access logs from a reader and enqueues them into the harvester buffer.
func (h *Harvester) HarvestIngressStream(ctx context.Context, reader io.Reader, domainMap map[string]string) error {
	items, err := ParseCaddyAccessStream(reader, domainMap)
	if err != nil {
		return err
	}
	for _, item := range items {
		h.EnqueueLog(item)
	}
	return nil
}

// ClassifyContainer resolves canonical resourceID, deploymentID, and resourceType for a container.
// Explicit primecloud.resource_type labels take precedence, and managed DB name prefixes
// (pc-pg-, pc-vk-, pc-my-, pc-mg-) are checked independently of primecloud.resource_id so
// both newly labeled and pre-existing running database containers classify as ResourceTypeDatabase.
func ClassifyContainer(cnt agentruntime.ContainerSummary) (resourceID, deploymentID, resourceType string) {
	resourceType = ResourceTypeApplication
	explicitType := false

	if cnt.Labels != nil {
		if rid, ok := cnt.Labels["primecloud.resource_id"]; ok && rid != "" {
			resourceID = rid
		} else if rid, ok := cnt.Labels["primecloud.application_id"]; ok && rid != "" {
			resourceID = rid
		}

		if did, ok := cnt.Labels["primecloud.deployment_id"]; ok && did != "" {
			deploymentID = did
		} else if did, ok := cnt.Labels["primecloud.instance_id"]; ok && did != "" {
			deploymentID = did
		}

		// 1. Check explicit primecloud.resource_type label FIRST
		if rtLabel, ok := cnt.Labels["primecloud.resource_type"]; ok && strings.TrimSpace(rtLabel) != "" {
			switch strings.ToLower(strings.TrimSpace(rtLabel)) {
			case "database", "postgres", "postgresql", "valkey", "redis", "mysql", "mongodb", "mongo":
				resourceType = ResourceTypeDatabase
				explicitType = true
			case "application", "app":
				resourceType = ResourceTypeApplication
				explicitType = true
			case "deployment":
				resourceType = ResourceTypeDeployment
				explicitType = true
			case "build":
				resourceType = ResourceTypeBuild
				explicitType = true
			case "ingress":
				resourceType = ResourceTypeIngress
				explicitType = true
			}
		}

		// Check database engine labels as secondary explicit signal
		if !explicitType {
			if eng := strings.TrimSpace(cnt.Labels["primecloud.database_engine"]); eng != "" {
				resourceType = ResourceTypeDatabase
				explicitType = true
			} else if eng := strings.TrimSpace(cnt.Labels["primecloud.engine"]); eng != "" {
				switch strings.ToLower(eng) {
				case "postgres", "postgresql", "valkey", "redis", "mysql", "mongodb", "mongo":
					resourceType = ResourceTypeDatabase
					explicitType = true
				}
			}
		}
	}

	// 2. Run managed DB name-prefix detection INDEPENDENTLY of primecloud.resource_id
	if len(cnt.Names) > 0 {
		cleanName := strings.TrimPrefix(cnt.Names[0], "/")
		dbPrefixes := []string{"pc-pg-", "pc-vk-", "pc-my-", "pc-mg-"}
		matchedDBPrefix := false
		for _, prefix := range dbPrefixes {
			if strings.HasPrefix(cleanName, prefix) {
				if !explicitType {
					resourceType = ResourceTypeDatabase
				}
				if resourceID == "" {
					resourceID = strings.TrimPrefix(cleanName, prefix)
				}
				matchedDBPrefix = true
				break
			}
		}

		if !matchedDBPrefix && resourceID == "" {
			if strings.HasPrefix(cleanName, "pc-app-") {
				resourceID = strings.TrimPrefix(cleanName, "pc-app-")
				if !explicitType {
					resourceType = ResourceTypeApplication
				}
			} else if strings.HasPrefix(cleanName, "pc-") && !strings.HasPrefix(cleanName, "primecloud-") {
				// Canonical application container naming: pc-{slug}-{replica_index}-{dep_short}
				// E.g. pc-sambackend-0-3e2849fb
				parts := strings.Split(cleanName, "-")
				if len(parts) >= 4 {
					resourceID = strings.Join(parts[1:len(parts)-2], "-")
					if deploymentID == "" {
						deploymentID = parts[len(parts)-1]
					}
				} else if len(parts) >= 2 {
					resourceID = strings.TrimPrefix(cleanName, "pc-")
				}
				if !explicitType {
					resourceType = ResourceTypeApplication
				}
			}
		}
	}

	return resourceID, deploymentID, resourceType
}

// DiscoverAndHarvestOnce inspects all running and exited containers and harvests their logs.
func (h *Harvester) DiscoverAndHarvestOnce(ctx context.Context) error {
	if h.rt == nil {
		return nil
	}

	containers, err := h.rt.ListContainers(ctx, true) // Include exited/crashed containers to capture crash logs
	if err != nil {
		return fmt.Errorf("failed to list containers: %w", err)
	}

	for _, cnt := range containers {
		resourceID, deploymentID, resourceType := ClassifyContainer(cnt)
		if resourceID == "" {
			continue
		}

		harvestCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		if err := h.HarvestContainerWithMetadata(harvestCtx, cnt.ID, resourceID, deploymentID, resourceType); err != nil {
			h.logger.Debug("container_log_harvest_skipped", "container_id", cnt.ID, "error", err)
		}
		cancel()
	}

	return nil
}

// HarvestCaddyAccessLog drains new Caddy edge access logs and enqueues them into the harvester buffer.
func (h *Harvester) HarvestCaddyAccessLog(ctx context.Context) error {
	h.mu.Lock()
	tailer := h.caddyTailer
	h.mu.Unlock()

	if tailer == nil {
		return nil
	}

	items, err := tailer.DrainNewLogs()
	if err != nil {
		h.logger.Debug("caddy_access_log_drain_failed", "error", err)
		return err
	}

	for _, item := range items {
		h.EnqueueLog(item)
	}
	return nil
}

// Start boots real-time container streaming (or fallback polling), Caddy access log tailing,
// and the high-throughput 250ms / 200-item micro-batching flusher loop.
func (h *Harvester) Start(ctx context.Context) {
	h.logger.Info("log_harvester_started",
		"batch_size", h.batchSize,
		"flush_interval_ms", h.flushInterval.Milliseconds(),
		"flush_threshold", h.flushThreshold,
		"max_concurrent_flushes", h.maxConcurrentFlushes,
		"gzip_enabled", h.enableGzip,
		"streaming_mode", h.streamMgr != nil && h.streamMgr.SupportsStreaming(),
		"control_plane_url", h.controlPlaneURL,
	)

	var subWG sync.WaitGroup

	// 1. Start live ContainerStreamManager if runtime supports Follow streaming
	streamingEnabled := h.streamMgr != nil && h.streamMgr.SupportsStreaming()
	if streamingEnabled {
		subWG.Add(1)
		go func() {
			defer subWG.Done()
			h.streamMgr.Start(ctx)
		}()
	}

	flushInterval := h.flushInterval
	if flushInterval <= 0 {
		flushInterval = DefaultFlushInterval
	}
	flushTicker := time.NewTicker(flushInterval)
	defer flushTicker.Stop()

	pollInterval := h.batchInterval
	if pollInterval <= 0 {
		pollInterval = 5 * time.Second
	}
	pollTicker := time.NewTicker(pollInterval)
	defer pollTicker.Stop()

	ingressInterval := 2 * time.Second
	if pollInterval < ingressInterval {
		ingressInterval = pollInterval
	}
	ingressTicker := time.NewTicker(ingressInterval)
	defer ingressTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			subWG.Wait()
			// Final drain on shutdown
			flushCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			_ = h.DrainBatches(flushCtx)
			cancel()
			if h.cursorStore != nil {
				_ = h.cursorStore.Close()
			}
			h.logger.Info("log_harvester_stopped")
			return

		case <-pollTicker.C:
			if !streamingEnabled {
				harvestCtx, cancelHarvest := context.WithTimeout(ctx, 5*time.Second)
				_ = h.DiscoverAndHarvestOnce(harvestCtx)
				cancelHarvest()
			}

		case <-ingressTicker.C:
			ingressCtx, cancelIngress := context.WithTimeout(ctx, 5*time.Second)
			_ = h.HarvestCaddyAccessLog(ingressCtx)
			cancelIngress()

		case <-flushTicker.C:
			flushCtx, cancelFlush := context.WithTimeout(ctx, 15*time.Second)
			if err := h.DrainBatches(flushCtx); err != nil {
				h.logger.Warn("log_flush_failed", "error", err)
			}
			cancelFlush()

		case <-h.flushWakeCh:
			flushCtx, cancelFlush := context.WithTimeout(ctx, 15*time.Second)
			if err := h.DrainBatches(flushCtx); err != nil {
				h.logger.Warn("log_flush_failed", "error", err)
			}
			cancelFlush()
		}
	}
}
