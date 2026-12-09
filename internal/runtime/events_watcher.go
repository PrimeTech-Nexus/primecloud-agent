// Package runtime provides real-time Docker container event watching and crash loop detection.
package runtime

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// CrashLoopThreshold is the minimum number of non-zero exits within CrashLoopWindow
	// required to trigger a CONTAINER_CRASH_LOOP event.
	CrashLoopThreshold = 3
	// CrashLoopWindow is the sliding time window used to detect crash loops.
	CrashLoopWindow = 5 * time.Minute
	// EventTailLogLines is the number of trailing container log lines captured on fatal container events.
	EventTailLogLines = 40
	// maxEventLogReadBytes bounds memory when reading container logs for event diagnostics.
	maxEventLogReadBytes = 256 * 1024
)

var eventSecretRedactionPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)(api[_-]?key|secret|password|passwd|token|auth|bearer)\s*[:=]\s*["']?([^\s"']+)["']?`),
	regexp.MustCompile(`(?i)((?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|rediss|valkey):\/\/)[^\s:]+:([^\s@]+)@`),
	regexp.MustCompile(`sk_(?:test|live)_[0-9a-zA-Z]{24,}`),
	regexp.MustCompile(`(?i)bearer\s+[A-Za-z0-9\-\._~\+\/]+=*`),
}

// SystemLogSink receives synthetic stream="system" markers emitted by EventsWatcher.
type SystemLogSink func(
	resourceType string,
	resourceID string,
	deploymentID string,
	containerID string,
	severity string,
	message string,
	structuredData map[string]interface{},
	ts time.Time,
)

// LogTailExtractor optionally overrides how trailing container log lines are extracted and redacted.
type LogTailExtractor func(ctx context.Context, containerID string, maxLines int) string

// IngestEventPayload represents the structured container event payload sent to
// POST /v1/monitoring/ingest/events on the Control Plane.
type IngestEventPayload struct {
	EventType     string                 `json:"event_type"`
	Severity      string                 `json:"severity"`
	ResourceType  string                 `json:"resource_type"`
	ResourceID    string                 `json:"resource_id"`
	DeploymentID  string                 `json:"deployment_id,omitempty"`
	ContainerID   string                 `json:"container_id"`
	ContainerName string                 `json:"container_name,omitempty"`
	NodeID        string                 `json:"node_id,omitempty"`
	Message       string                 `json:"message"`
	ExitCode      int                    `json:"exit_code,omitempty"`
	OOMKilled     bool                   `json:"oom_killed,omitempty"`
	RestartCount  int                    `json:"restart_count,omitempty"`
	FailingStreak int                    `json:"failing_streak,omitempty"`
	StateError    string                 `json:"state_error,omitempty"`
	HealthLog     string                 `json:"health_log,omitempty"`
	TailLogs      string                 `json:"tail_logs,omitempty"`
	Metadata      map[string]interface{} `json:"metadata,omitempty"`
	OccurredAt    time.Time              `json:"occurred_at"`
}

// EventsWatcherConfig configures a container lifecycle EventsWatcher.
type EventsWatcherConfig struct {
	Runtime          ContainerRuntime
	ControlPlaneURL  string
	AgentKey         string
	NodeID           string
	HTTPClient       *http.Client
	SystemLogSink    SystemLogSink
	LogTailExtractor LogTailExtractor
	Logger           *slog.Logger
	CrashLoopWindow  time.Duration
	CrashLoopMin     int
	ReconnectBackoff time.Duration
}

// EventsWatcher subscribes to Docker container lifecycle events (die, oom, kill, restart, start, health_status),
// detects OOM kills, abnormal exits, unhealthy transitions, and crash loops, reports structured events
// to the Control Plane, and emits synthetic stream="system" log markers.
type EventsWatcher struct {
	rt               ContainerRuntime
	controlPlaneURL  string
	agentKey         string
	nodeID           string
	httpClient       *http.Client
	systemLogSink    SystemLogSink
	logTailExtractor LogTailExtractor
	logger           *slog.Logger
	crashLoopWindow  time.Duration
	crashLoopMin     int
	reconnectBackoff time.Duration

	mu           sync.Mutex
	crashHistory map[string][]time.Time // resource/container key -> non-zero exit timestamps
}

// NewEventsWatcher constructs a new EventsWatcher.
func NewEventsWatcher(cfg EventsWatcherConfig) *EventsWatcher {
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 10 * time.Second}
	}
	cleanURL := strings.TrimRight(cfg.ControlPlaneURL, "/")
	if cleanURL != "" {
		if strings.HasSuffix(cleanURL, ":50051") {
			cleanURL = strings.TrimSuffix(cleanURL, ":50051") + ":8000"
		}
		if !strings.HasPrefix(cleanURL, "http://") && !strings.HasPrefix(cleanURL, "https://") {
			cleanURL = "http://" + cleanURL
		}
	}
	window := cfg.CrashLoopWindow
	if window <= 0 {
		window = CrashLoopWindow
	}
	minExits := cfg.CrashLoopMin
	if minExits <= 0 {
		minExits = CrashLoopThreshold
	}
	backoff := cfg.ReconnectBackoff
	if backoff <= 0 {
		backoff = 2 * time.Second
	}

	return &EventsWatcher{
		rt:               cfg.Runtime,
		controlPlaneURL:  cleanURL,
		agentKey:         cfg.AgentKey,
		nodeID:           cfg.NodeID,
		httpClient:       httpClient,
		systemLogSink:    cfg.SystemLogSink,
		logTailExtractor: cfg.LogTailExtractor,
		logger:           logger.With("component", "docker_events_watcher"),
		crashLoopWindow:  window,
		crashLoopMin:     minExits,
		reconnectBackoff: backoff,
		crashHistory:     make(map[string][]time.Time),
	}
}

// Start subscribes to container lifecycle events until ctx is cancelled.
// Gracefully returns without error if the runtime does not implement ContainerEventsSubscriber.
func (w *EventsWatcher) Start(ctx context.Context) {
	if w == nil || w.rt == nil {
		return
	}
	sub, ok := w.rt.(ContainerEventsSubscriber)
	if !ok {
		w.logger.Debug("events_watcher_skipped_runtime_unsupported")
		return
	}

	w.logger.Info("docker_events_watcher_started", "control_plane_url", w.controlPlaneURL)
	backoff := w.reconnectBackoff

	for {
		if ctx.Err() != nil {
			w.logger.Info("docker_events_watcher_stopped")
			return
		}

		evCh, errCh := sub.SubscribeContainerEvents(ctx)
		streamActive := true
		for streamActive {
			select {
			case <-ctx.Done():
				w.logger.Info("docker_events_watcher_stopped")
				return
			case err, ok := <-errCh:
				if ok && err != nil && ctx.Err() == nil {
					w.logger.Warn("docker_events_stream_error_reconnecting", "error", err, "backoff", backoff)
				}
				streamActive = false
			case ev, ok := <-evCh:
				if !ok {
					streamActive = false
					continue
				}
				backoff = w.reconnectBackoff // Reset backoff upon receiving live events
				w.HandleEvent(ctx, ev)
			}
		}

		select {
		case <-ctx.Done():
			w.logger.Info("docker_events_watcher_stopped")
			return
		case <-time.After(backoff):
			if backoff < 30*time.Second {
				backoff *= 2
				if backoff > 30*time.Second {
					backoff = 30 * time.Second
				}
			}
		}
	}
}

// HandleEvent processes a single container lifecycle event. Exported for direct unit testing.
func (w *EventsWatcher) HandleEvent(ctx context.Context, ev ContainerEvent) {
	action := strings.ToLower(strings.TrimSpace(ev.Action))
	if !isWatchedContainerAction(action) {
		return
	}

	var inspect *ContainerInspect
	if w.rt != nil && ev.ContainerID != "" {
		inspectCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		insp, err := w.rt.InspectContainer(inspectCtx, ev.ContainerID)
		cancel()
		if err == nil && insp != nil {
			inspect = insp
		}
	}

	if !isPrimeCloudManagedEvent(ev, inspect) {
		return
	}

	resourceType, resourceID, deploymentID, containerName := classifyEventContainer(ev, inspect)
	if resourceID == "" {
		return
	}

	ts := ev.Time
	if ts.IsZero() {
		ts = time.Now().UTC()
	}

	// Determine exit code and OOM state from inspect + attributes
	exitCode := 0
	oomKilled := false
	restartCount := 0
	failingStreak := 0
	stateError := ""
	healthLogText := ""

	if ecStr, ok := ev.Attributes["exitCode"]; ok {
		if parsed, err := strconv.Atoi(strings.TrimSpace(ecStr)); err == nil {
			exitCode = parsed
		}
	}
	if inspect != nil {
		if inspect.ExitCode != 0 {
			exitCode = inspect.ExitCode
		}
		oomKilled = inspect.OOMKilled
		restartCount = inspect.RestartCount
		failingStreak = inspect.FailingStreak
		stateError = inspect.StateError
		if inspect.LastHealthLog != nil {
			healthLogText = strings.TrimSpace(inspect.LastHealthLog.Output)
			if len(healthLogText) > 512 {
				healthLogText = healthLogText[:512]
			}
		}
	}

	isOOM := action == "oom" || oomKilled
	isUnhealthy := action == "health_status: unhealthy" || strings.HasSuffix(action, ": unhealthy")
	isAbnormalDie := action == "die" && (exitCode != 0 || oomKilled)

	// Emit synthetic informational lifecycle markers for start/restart/kill/healthy without triggering failure events
	if !isOOM && !isUnhealthy && !isAbnormalDie {
		if action == "start" || action == "restart" || action == "kill" || action == "health_status: healthy" || (action == "die" && exitCode == 0) {
			msg := fmt.Sprintf("Container lifecycle event: %s", ev.Action)
			if action == "die" {
				msg = "Container exited cleanly (exit code 0)"
			}
			w.emitSystemLog(resourceType, resourceID, deploymentID, ev.ContainerID, "INFO", msg, map[string]interface{}{
				"event_action":   ev.Action,
				"container_name": containerName,
				"restart_count":  restartCount,
			}, ts)
		}
		return
	}

	// Capture last 40 lines of container logs for OOM, abnormal die, or unhealthy transitions
	tailLogs := w.extractTailLogs(ctx, ev.ContainerID, EventTailLogLines)

	eventType := "CONTAINER_EXITED_ABNORMALLY"
	severity := "ERROR"
	var msg string

	switch {
	case isOOM:
		eventType = "CONTAINER_OOM_KILLED"
		severity = "FATAL"
		msg = fmt.Sprintf("Container %s was OOM killed (exit code %d, restarts=%d)", containerName, exitCode, restartCount)
	case isUnhealthy:
		eventType = "CONTAINER_UNHEALTHY"
		severity = "ERROR"
		msg = fmt.Sprintf("Container %s reported unhealthy status (failing_streak=%d)", containerName, failingStreak)
		if healthLogText != "" {
			msg = fmt.Sprintf("%s: %s", msg, healthLogText)
		}
	case isAbnormalDie:
		eventType = "CONTAINER_EXITED_ABNORMALLY"
		severity = "ERROR"
		msg = fmt.Sprintf("Container %s exited abnormally with code %d (restarts=%d)", containerName, exitCode, restartCount)
		if stateError != "" {
			msg = fmt.Sprintf("%s: %s", msg, stateError)
		}
	}

	basePayload := IngestEventPayload{
		EventType:     eventType,
		Severity:      severity,
		ResourceType:  resourceType,
		ResourceID:    resourceID,
		DeploymentID:  deploymentID,
		ContainerID:   ev.ContainerID,
		ContainerName: containerName,
		NodeID:        w.nodeID,
		Message:       msg,
		ExitCode:      exitCode,
		OOMKilled:     isOOM,
		RestartCount:  restartCount,
		FailingStreak: failingStreak,
		StateError:    stateError,
		HealthLog:     redactEventText(healthLogText),
		TailLogs:      tailLogs,
		Metadata: map[string]interface{}{
			"docker_action":  ev.Action,
			"exit_code":      exitCode,
			"oom_killed":     isOOM,
			"restart_count":  restartCount,
			"failing_streak": failingStreak,
			"state_error":    stateError,
			"health_log":     redactEventText(healthLogText),
		},
		OccurredAt: ts,
	}

	// Post primary event to Control Plane
	postCtx, cancelPost := context.WithTimeout(ctx, 5*time.Second)
	if err := w.postEvent(postCtx, basePayload); err != nil {
		w.logger.Warn("failed_posting_container_event", "event_type", eventType, "container_id", ev.ContainerID, "error", err)
	}
	cancelPost()

	// Enqueue synthetic stream="system" log marker
	sysData := map[string]interface{}{
		"event_type":     eventType,
		"docker_action":  ev.Action,
		"exit_code":      exitCode,
		"oom_killed":     isOOM,
		"restart_count":  restartCount,
		"failing_streak": failingStreak,
		"state_error":    stateError,
	}
	if healthLogText != "" {
		sysData["health_log"] = redactEventText(healthLogText)
	}
	w.emitSystemLog(resourceType, resourceID, deploymentID, ev.ContainerID, severity, msg, sysData, ts)

	// Track crash loops on non-zero die events (>= 3 non-zero exits in 5 min -> CONTAINER_CRASH_LOOP)
	if isAbnormalDie {
		crashKey := resourceID
		if crashKey == "" {
			crashKey = ev.ContainerID
		}
		exitCount := w.recordAbnormalExit(crashKey, ts)
		if exitCount >= w.crashLoopMin {
			loopMsg := fmt.Sprintf("Container %s is in a crash loop (%d non-zero exits in %s; last exit code %d)",
				containerName, exitCount, w.crashLoopWindow.Round(time.Second), exitCode)
			loopPayload := basePayload
			loopPayload.EventType = "CONTAINER_CRASH_LOOP"
			loopPayload.Severity = "FATAL"
			loopPayload.Message = loopMsg
			loopPayload.Metadata = map[string]interface{}{
				"docker_action":      ev.Action,
				"exit_code":          exitCode,
				"oom_killed":         isOOM,
				"restart_count":      restartCount,
				"recent_crash_count": exitCount,
				"window_seconds":     int(w.crashLoopWindow.Seconds()),
			}

			loopCtx, cancelLoop := context.WithTimeout(ctx, 5*time.Second)
			if err := w.postEvent(loopCtx, loopPayload); err != nil {
				w.logger.Warn("failed_posting_crash_loop_event", "container_id", ev.ContainerID, "error", err)
			}
			cancelLoop()

			w.emitSystemLog(resourceType, resourceID, deploymentID, ev.ContainerID, "FATAL", loopMsg, loopPayload.Metadata, ts)
		}
	}
}

func (w *EventsWatcher) recordAbnormalExit(key string, ts time.Time) int {
	w.mu.Lock()
	defer w.mu.Unlock()

	cutoff := ts.Add(-w.crashLoopWindow)
	existing := w.crashHistory[key]
	filtered := existing[:0]
	for _, t := range existing {
		if !t.Before(cutoff) {
			filtered = append(filtered, t)
		}
	}
	filtered = append(filtered, ts)
	w.crashHistory[key] = filtered
	return len(filtered)
}

func (w *EventsWatcher) emitSystemLog(
	resourceType, resourceID, deploymentID, containerID, severity, message string,
	structuredData map[string]interface{},
	ts time.Time,
) {
	if w.systemLogSink == nil {
		return
	}
	w.systemLogSink(resourceType, resourceID, deploymentID, containerID, severity, message, structuredData, ts)
}

func (w *EventsWatcher) postEvent(ctx context.Context, payload IngestEventPayload) error {
	if w.controlPlaneURL == "" {
		return nil
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("failed to marshal event payload: %w", err)
	}

	url := fmt.Sprintf("%s/v1/monitoring/ingest/events", w.controlPlaneURL)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("failed to build event ingest request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if w.agentKey != "" {
		req.Header.Set("X-Agent-Key", w.agentKey)
	}
	if w.nodeID != "" {
		senderID := w.nodeID
		if !strings.HasPrefix(senderID, "agent:") {
			senderID = "agent:" + senderID
		}
		req.Header.Set("X-Sender-Identity", senderID)
	}

	resp, err := w.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("control plane event ingestion unreachable: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}
	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
	return fmt.Errorf("event ingestion rejected (status %d): %s", resp.StatusCode, strings.TrimSpace(string(bodyBytes)))
}

func (w *EventsWatcher) extractTailLogs(ctx context.Context, containerID string, maxLines int) string {
	if containerID == "" {
		return ""
	}
	if w.logTailExtractor != nil {
		return w.logTailExtractor(ctx, containerID, maxLines)
	}
	if w.rt == nil {
		return ""
	}

	logCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	reader, err := w.rt.GetContainerLogs(logCtx, containerID)
	if err != nil || reader == nil {
		return ""
	}
	defer reader.Close()

	raw, err := io.ReadAll(io.LimitReader(reader, maxEventLogReadBytes))
	if err != nil || len(raw) == 0 {
		return ""
	}

	plain := demuxOrPlainBytes(raw)
	lines := strings.Split(strings.TrimRight(plain, "\r\n"), "\n")
	var cleaned []string
	for _, l := range lines {
		t := strings.TrimRight(l, "\r")
		if strings.TrimSpace(t) == "" {
			continue
		}
		cleaned = append(cleaned, t)
	}
	if len(cleaned) > maxLines {
		cleaned = cleaned[len(cleaned)-maxLines:]
	}
	joined := redactEventText(strings.Join(cleaned, "\n"))
	if len(joined) > 8192 {
		joined = joined[len(joined)-8192:]
	}
	return joined
}

func demuxOrPlainBytes(raw []byte) string {
	if len(raw) >= 8 && (raw[0] == 1 || raw[0] == 2) && raw[1] == 0 && raw[2] == 0 && raw[3] == 0 {
		var sb strings.Builder
		off := 0
		for off+8 <= len(raw) {
			streamType := raw[off]
			if (streamType != 0 && streamType != 1 && streamType != 2) || raw[off+1] != 0 || raw[off+2] != 0 || raw[off+3] != 0 {
				return string(raw)
			}
			size := int(binary.BigEndian.Uint32(raw[off+4 : off+8]))
			off += 8
			if size < 0 || off+size > len(raw) {
				sb.Write(raw[off:])
				break
			}
			sb.Write(raw[off : off+size])
			off += size
		}
		return sb.String()
	}
	return string(raw)
}

func redactEventText(s string) string {
	out := s
	for _, pat := range eventSecretRedactionPatterns {
		out = pat.ReplaceAllString(out, "[REDACTED_SECRET]")
	}
	return out
}

func isWatchedContainerAction(action string) bool {
	switch action {
	case "die", "oom", "kill", "restart", "start", "health_status":
		return true
	default:
		return strings.HasPrefix(action, "health_status:")
	}
}

func isPrimeCloudManagedEvent(ev ContainerEvent, inspect *ContainerInspect) bool {
	checkLabels := func(labels map[string]string) bool {
		if labels == nil {
			return false
		}
		if labels["primecloud.managed"] == "true" ||
			labels["primecloud.resource_id"] != "" ||
			labels["primecloud.application_id"] != "" {
			return true
		}
		return false
	}

	if checkLabels(ev.Attributes) {
		return true
	}
	if inspect != nil && checkLabels(inspect.Labels) {
		return true
	}

	name := strings.TrimPrefix(ev.Attributes["name"], "/")
	if name == "" && inspect != nil {
		name = strings.TrimPrefix(inspect.Name, "/")
	}
	if strings.HasPrefix(name, "pc-") && !strings.HasPrefix(name, "primecloud-") {
		return true
	}
	return false
}

func classifyEventContainer(ev ContainerEvent, inspect *ContainerInspect) (resourceType, resourceID, deploymentID, containerName string) {
	labels := make(map[string]string)
	for k, v := range ev.Attributes {
		labels[k] = v
	}
	if inspect != nil {
		for k, v := range inspect.Labels {
			labels[k] = v
		}
		containerName = strings.TrimPrefix(inspect.Name, "/")
	}
	if containerName == "" {
		containerName = strings.TrimPrefix(ev.Attributes["name"], "/")
	}

	resourceType = "application"
	if rt := strings.ToLower(strings.TrimSpace(labels["primecloud.resource_type"])); rt != "" {
		switch rt {
		case "database", "postgres", "postgresql", "valkey", "redis", "mysql", "mongodb":
			resourceType = "database"
		case "application", "deployment", "build", "ingress":
			resourceType = rt
		}
	} else if labels["primecloud.database_engine"] != "" || labels["primecloud.engine"] != "" {
		resourceType = "database"
	}

	if rid := labels["primecloud.resource_id"]; rid != "" {
		resourceID = rid
	} else if aid := labels["primecloud.application_id"]; aid != "" {
		resourceID = aid
	}

	if did := labels["primecloud.deployment_id"]; did != "" {
		deploymentID = did
	} else if iid := labels["primecloud.instance_id"]; iid != "" {
		deploymentID = iid
	}

	// Check DB name prefixes independently of primecloud.resource_id
	for _, prefix := range []string{"pc-pg-", "pc-vk-", "pc-my-", "pc-mg-"} {
		if strings.HasPrefix(containerName, prefix) {
			if labels["primecloud.resource_type"] == "" {
				resourceType = "database"
			}
			if resourceID == "" {
				resourceID = strings.TrimPrefix(containerName, prefix)
			}
			break
		}
	}

	if resourceID == "" && containerName != "" {
		if strings.HasPrefix(containerName, "pc-app-") {
			resourceID = strings.TrimPrefix(containerName, "pc-app-")
		} else if strings.HasPrefix(containerName, "pc-") && !strings.HasPrefix(containerName, "primecloud-") {
			parts := strings.Split(containerName, "-")
			if len(parts) >= 4 {
				resourceID = strings.Join(parts[1:len(parts)-2], "-")
				if deploymentID == "" {
					deploymentID = parts[len(parts)-1]
				}
			} else if len(parts) >= 2 {
				resourceID = strings.TrimPrefix(containerName, "pc-")
			}
		}
	}

	if containerName == "" {
		containerName = ev.ContainerID
	}
	return resourceType, resourceID, deploymentID, containerName
}
