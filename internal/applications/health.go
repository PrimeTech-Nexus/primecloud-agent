// Package applications manages customer application lifecycle, deployment, health verification, and secrets injection.
package applications

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/primecloud/primecloud-agent/internal/logs"
	"github.com/primecloud/primecloud-agent/internal/runtime"
)

var (
	secretRedactionPattern = regexp.MustCompile(`(?i)(password|passwd|secret|token|api[_-]?key|access_token|refresh_token|client_secret|auth)\s*[:=]\s*[^\s"']+`)
	privateKeyPattern      = regexp.MustCompile(`-----BEGIN [A-Z ]+ PRIVATE KEY-----[\s\S]*?-----END [A-Z ]+ PRIVATE KEY-----`)
	stripeKeyPattern       = regexp.MustCompile(`sk_(?:test|live)_[0-9a-zA-Z]{24,}`)
	jwtPattern             = regexp.MustCompile(`ey[A-Za-z0-9-_=]+\.[A-Za-z0-9-_=]+\.[A-Za-z0-9-_.+/=]*`)
	bearerPattern          = regexp.MustCompile(`(?i)bearer\s+[A-Za-z0-9\-\._~\+\/]+=*`)
	internalIPPattern      = regexp.MustCompile(`\b(?:167\.86\.73\.\d+|10\.240\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+|192\.168\.\d+\.\d+)(?::\d+)?\b`)
	internalSocketPattern  = regexp.MustCompile(`/(?:var/run|run)/[a-zA-Z0-9_\-\./]+\.sock`)
	internalNodePattern    = regexp.MustCompile(`(?i)\bpc-node-\d+\b`)
	connectionURLPattern   = regexp.MustCompile(`(?i)((?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|rediss|valkey):\/\/)[^\s:]+:([^\s@]+)@`)
)

// MaxProbeBodySnippetBytes limits captured HTTP health-check response body snippets to 512 bytes.
const MaxProbeBodySnippetBytes = 512

// ReadinessError carries structured failure diagnostics from WaitForContainerReady and Deployer.Deploy
// so callers (such as deploy_application and health_check_application) can emit structured ResultJson.
type ReadinessError struct {
	Stage         string `json:"stage,omitempty"`
	ContainerID   string `json:"container_id,omitempty"`
	HostPort      int    `json:"host_port,omitempty"`
	ExitCode      int    `json:"exit_code,omitempty"`
	OOMKilled     bool   `json:"oom_killed,omitempty"`
	FailingStreak int    `json:"failing_streak,omitempty"`
	HealthLog     string `json:"health_log,omitempty"`
	CrashLogs     string `json:"crash_logs,omitempty"`
	HTTPStatus    int    `json:"http_status,omitempty"`
	ProbeBody     string `json:"probe_body,omitempty"`
	Message       string `json:"message,omitempty"`
	Err           error  `json:"-"`
}

func (e *ReadinessError) Error() string {
	if e == nil {
		return ""
	}
	if e.Message != "" {
		return e.Message
	}
	if e.Err != nil {
		return e.Err.Error()
	}
	return "container readiness check failed"
}

func (e *ReadinessError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// HTTPProbeResult captures detailed diagnostics from an HTTP health probe.
type HTTPProbeResult struct {
	OK         bool   `json:"ok"`
	StatusCode int    `json:"http_status"`
	Body       string `json:"probe_body,omitempty"`
	LatencyMs  int64  `json:"latency_ms"`
	Attempts   int    `json:"attempts,omitempty"`
	Error      string `json:"error,omitempty"`
}

// SanitizeCrashLogs scrubs secret patterns, database/cache URLs, internal IPs, and internal platform socket paths,
// while preserving customer application tracebacks, and bounds output to 4096 bytes.
func SanitizeCrashLogs(raw string) string {
	scrubbed := connectionURLPattern.ReplaceAllString(raw, "${1}[REDACTED]:***REDACTED***@")
	scrubbed = privateKeyPattern.ReplaceAllString(scrubbed, "[REDACTED_PRIVATE_KEY]")
	scrubbed = stripeKeyPattern.ReplaceAllString(scrubbed, "***REDACTED***")
	scrubbed = jwtPattern.ReplaceAllString(scrubbed, "***REDACTED***")
	scrubbed = bearerPattern.ReplaceAllString(scrubbed, "Bearer ***REDACTED***")
	scrubbed = secretRedactionPattern.ReplaceAllString(scrubbed, "$1=***REDACTED***")
	scrubbed = internalIPPattern.ReplaceAllString(scrubbed, "[REDACTED_IP]")
	scrubbed = internalSocketPattern.ReplaceAllString(scrubbed, "[REDACTED_SOCKET]")
	scrubbed = internalNodePattern.ReplaceAllString(scrubbed, "[REDACTED_NODE]")
	if len(scrubbed) > 4096 {
		scrubbed = scrubbed[len(scrubbed)-4096:]
	}
	return scrubbed
}

// ExtractContainerCrashLogs fetches the last log lines from a container for customer diagnostics with secrets redacted.
// Preserves complete multiline tracebacks stored in StructuredData["raw_traceback"] instead of stripping them to 1 line.
func ExtractContainerCrashLogs(ctx context.Context, rt runtime.ContainerRuntime, containerID string) string {
	if rt == nil {
		return ""
	}
	reader, err := rt.GetContainerLogs(ctx, containerID)
	if err != nil || reader == nil {
		return ""
	}
	defer reader.Close()

	items, err := logs.DemuxDockerLogStream(reader, "stdout")
	if err != nil || len(items) == 0 {
		return ""
	}

	var lines []string
	start := 0
	if len(items) > 50 {
		start = len(items) - 50
	}
	for i := start; i < len(items); i++ {
		var msg string
		if items[i].StructuredData != nil {
			if rawTb, ok := items[i].StructuredData["raw_traceback"].(string); ok && strings.TrimSpace(rawTb) != "" {
				msg = strings.TrimSpace(rawTb)
			}
		}
		if msg == "" {
			msg = strings.TrimSpace(items[i].Message)
		}
		if msg != "" {
			lines = append(lines, msg)
		}
	}
	if len(lines) == 0 {
		return ""
	}
	return SanitizeCrashLogs(strings.Join(lines, "\n"))
}

// extractContainerCrashLogs provides internal backward compatibility.
func extractContainerCrashLogs(ctx context.Context, rt runtime.ContainerRuntime, containerID string) string {
	return ExtractContainerCrashLogs(ctx, rt, containerID)
}

func isASGIOrGunicornContext(inspect *runtime.ContainerInspect, crashLogs string) bool {
	lowerLogs := strings.ToLower(crashLogs)
	if strings.Contains(lowerLogs, "uvicorn") || strings.Contains(lowerLogs, "gunicorn") {
		return true
	}
	if inspect != nil {
		for _, tok := range inspect.Cmd {
			lt := strings.ToLower(tok)
			if strings.Contains(lt, "uvicorn") || strings.Contains(lt, "gunicorn") {
				return true
			}
		}
		for _, tok := range inspect.Entrypoint {
			lt := strings.ToLower(tok)
			if strings.Contains(lt, "uvicorn") || strings.Contains(lt, "gunicorn") {
				return true
			}
		}
	}
	return false
}

// FormatExitReason constructs an informative, runtime-neutral human-readable description of why a container stopped.
func FormatExitReason(inspect *runtime.ContainerInspect, crashLogs string) string {
	if inspect == nil {
		return "unknown status"
	}
	desc := fmt.Sprintf("code %d", inspect.ExitCode)
	switch inspect.ExitCode {
	case 1:
		desc = "code 1 (General application error / uncaught exception)"
	case 2:
		desc = "code 2 (Invalid command argument, syntax error, or shell builtin misuse)"
	case 3:
		if isASGIOrGunicornContext(inspect, crashLogs) {
			desc = "code 3 (ASGI/Uvicorn startup failure: application import, lifespan startup, or dependency error)"
		} else {
			desc = "code 3 (Application initialization or startup error)"
		}
	case 126:
		desc = "code 126 (Command cannot be executed / permission denied)"
	case 127:
		desc = "code 127 (Command not found / executable missing from PATH)"
	case 134:
		desc = "code 134 (SIGABRT / process aborted)"
	case 137:
		if inspect.OOMKilled {
			desc = "code 137 (Out of Memory / OOMKilled)"
		} else {
			desc = "code 137 (SIGKILL / process killed)"
		}
	case 139:
		desc = "code 139 (SIGSEGV / segmentation fault)"
	case 143:
		desc = "code 143 (SIGTERM / graceful termination requested)"
	}

	if inspect.StateError != "" {
		desc = fmt.Sprintf("%s: %s", desc, inspect.StateError)
	}
	return desc
}

// formatExitReason keeps internal helper compatibility.
func formatExitReason(inspect *runtime.ContainerInspect, crashLogs string) string {
	return FormatExitReason(inspect, crashLogs)
}

func formatHealthLogSummary(inspect *runtime.ContainerInspect) string {
	if inspect == nil || inspect.LastHealthLog == nil {
		return ""
	}
	out := strings.TrimSpace(SanitizeCrashLogs(inspect.LastHealthLog.Output))
	if len(out) > 512 {
		out = out[:512]
	}
	if out == "" {
		return fmt.Sprintf("healthcheck exit code %d (failing_streak=%d)", inspect.LastHealthLog.ExitCode, inspect.FailingStreak)
	}
	return fmt.Sprintf("healthcheck exit code %d (failing_streak=%d): %s", inspect.LastHealthLog.ExitCode, inspect.FailingStreak, out)
}

func firstMappedHostPort(ports map[string]string) int {
	if len(ports) == 0 {
		return 0
	}
	// Prefer 8000/tcp if present, otherwise first valid positive port
	for _, key := range []string{"8000/tcp", "8000"} {
		if hpStr, ok := ports[key]; ok && hpStr != "" {
			if hp, err := strconv.Atoi(hpStr); err == nil && hp > 0 {
				return hp
			}
		}
	}
	for _, hpStr := range ports {
		if hp, err := strconv.Atoi(hpStr); err == nil && hp > 0 {
			return hp
		}
	}
	return 0
}

func probeTCPPort(ctx context.Context, hostPort int, timeout time.Duration) error {
	dialer := net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "tcp", fmt.Sprintf("127.0.0.1:%d", hostPort))
	if err != nil {
		return err
	}
	_ = conn.Close()
	return nil
}

// WaitForContainerReady polls container status until it is running and healthy or timeout occurs.
// When a container defines no Docker HEALTHCHECK (inspect.Health == ""), it performs an active TCP
// connect probe against the mapped host port (when present) plus a brief stability verification
// instead of returning nil immediately on poll #1 at 0ms.
func WaitForContainerReady(ctx context.Context, rt runtime.ContainerRuntime, containerID string, timeout time.Duration) error {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	deadline := time.Now().Add(timeout)

	var lastInspect *runtime.ContainerInspect
	var lastTCPErr error
	var lastHostPort int

	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		inspect, err := rt.InspectContainer(ctx, containerID)
		if err == nil && inspect != nil {
			lastInspect = inspect
			if inspect.Running {
				// 1. Container defines Docker HEALTHCHECK -> wait for healthy or unhealthy
				if inspect.Health != "" {
					if inspect.Health == "healthy" {
						return nil
					}
					if inspect.Health == "unhealthy" {
						crashLogs := ExtractContainerCrashLogs(ctx, rt, containerID)
						healthSummary := formatHealthLogSummary(inspect)
						msg := "container reported unhealthy status"
						if healthSummary != "" {
							msg = fmt.Sprintf("%s (%s)", msg, healthSummary)
						}
						if crashLogs != "" {
							msg = fmt.Sprintf("%s:\n%s", msg, crashLogs)
						}
						return &ReadinessError{
							Stage:         "readiness",
							ContainerID:   containerID,
							HostPort:      firstMappedHostPort(inspect.Ports),
							ExitCode:      inspect.ExitCode,
							OOMKilled:     inspect.OOMKilled,
							FailingStreak: inspect.FailingStreak,
							HealthLog:     healthSummary,
							CrashLogs:     crashLogs,
							Message:       msg,
						}
					}
				} else {
					// 2. No Docker HEALTHCHECK defined: active TCP probe (when host port mapped) + brief stability check
					hostPort := firstMappedHostPort(inspect.Ports)
					lastHostPort = hostPort
					tcpReady := true
					if hostPort > 0 {
						probeTimeout := 500 * time.Millisecond
						if rem := time.Until(deadline); rem < probeTimeout && rem > 0 {
							probeTimeout = rem
						}
						if tcpErr := probeTCPPort(ctx, hostPort, probeTimeout); tcpErr != nil {
							lastTCPErr = tcpErr
							tcpReady = false
						} else {
							lastTCPErr = nil
						}
					}

					if tcpReady {
						// Brief stability verification so 0ms immediate crashes are caught
						stabilityWait := 200 * time.Millisecond
						if rem := time.Until(deadline); rem < stabilityWait {
							stabilityWait = rem / 2
						}
						if stabilityWait > 0 {
							select {
							case <-ctx.Done():
								return ctx.Err()
							case <-time.After(stabilityWait):
							}
						}
						recheck, recErr := rt.InspectContainer(ctx, containerID)
						if recErr != nil || recheck == nil {
							return nil
						}
						lastInspect = recheck
						if recheck.Running {
							return nil
						}
						if recheck.State == "exited" || recheck.State == "dead" || !recheck.Running {
							crashLogs := extractContainerCrashLogs(ctx, rt, containerID)
							exitDesc := formatExitReason(recheck, crashLogs)
							msg := fmt.Sprintf("container exited prematurely with %s", exitDesc)
							if crashLogs != "" {
								msg = fmt.Sprintf("%s:\n%s", msg, crashLogs)
							}
							return &ReadinessError{
								Stage:       "readiness",
								ContainerID: containerID,
								HostPort:    hostPort,
								ExitCode:    recheck.ExitCode,
								OOMKilled:   recheck.OOMKilled,
								CrashLogs:   crashLogs,
								Message:     msg,
							}
						}
					}
				}
			} else if inspect.State == "exited" || inspect.State == "dead" {
				crashLogs := extractContainerCrashLogs(ctx, rt, containerID)
				exitDesc := formatExitReason(inspect, crashLogs)
				msg := fmt.Sprintf("container exited prematurely with %s", exitDesc)
				if crashLogs != "" {
					msg = fmt.Sprintf("%s:\n%s", msg, crashLogs)
				}
				return &ReadinessError{
					Stage:       "readiness",
					ContainerID: containerID,
					HostPort:    firstMappedHostPort(inspect.Ports),
					ExitCode:    inspect.ExitCode,
					OOMKilled:   inspect.OOMKilled,
					CrashLogs:   crashLogs,
					Message:     msg,
				}
			}
		}

		sleepDur := 250 * time.Millisecond
		if rem := time.Until(deadline); rem < sleepDur {
			if rem <= 0 {
				break
			}
			sleepDur = rem
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(sleepDur):
		}
	}

	crashLogs := ExtractContainerCrashLogs(ctx, rt, containerID)
	healthSummary := formatHealthLogSummary(lastInspect)
	msg := fmt.Sprintf("timeout waiting for container %s to become ready", containerID)
	if healthSummary != "" {
		msg = fmt.Sprintf("%s (%s)", msg, healthSummary)
	} else if lastTCPErr != nil {
		msg = fmt.Sprintf("%s (TCP probe on 127.0.0.1:%d failed: %v)", msg, lastHostPort, lastTCPErr)
	}
	if crashLogs != "" {
		msg = fmt.Sprintf("%s:\n%s", msg, crashLogs)
	}

	readinessErr := &ReadinessError{
		Stage:       "readiness",
		ContainerID: containerID,
		HostPort:    lastHostPort,
		HealthLog:   healthSummary,
		CrashLogs:   crashLogs,
		Message:     msg,
	}
	if lastInspect != nil {
		readinessErr.ExitCode = lastInspect.ExitCode
		readinessErr.OOMKilled = lastInspect.OOMKilled
		readinessErr.FailingStreak = lastInspect.FailingStreak
	}
	return readinessErr
}

// ProbeHTTP executes an HTTP GET probe against the container's exposed port.
func ProbeHTTP(ctx context.Context, url string, expectedStatus int) (bool, error) {
	res, err := ProbeHTTPDetailed(ctx, url, expectedStatus)
	if err != nil {
		return false, err
	}
	return res.OK, nil
}

// ProbeHTTPDetailed executes a single HTTP GET probe and returns exact status code,
// redacted response body snippet (up to 512 bytes), probe latency, and any transport error.
func ProbeHTTPDetailed(ctx context.Context, url string, expectedStatus int) (*HTTPProbeResult, error) {
	start := time.Now()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return &HTTPProbeResult{
			OK:        false,
			LatencyMs: time.Since(start).Milliseconds(),
			Error:     err.Error(),
		}, err
	}

	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	latencyMs := time.Since(start).Milliseconds()
	if err != nil {
		return &HTTPProbeResult{
			OK:        false,
			LatencyMs: latencyMs,
			Error:     err.Error(),
		}, err
	}
	defer resp.Body.Close()

	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, MaxProbeBodySnippetBytes))
	snippet := strings.TrimSpace(SanitizeCrashLogs(string(bodyBytes)))
	if len(snippet) > MaxProbeBodySnippetBytes {
		snippet = snippet[:MaxProbeBodySnippetBytes]
	}

	ok := resp.StatusCode >= 200 && resp.StatusCode < 400
	if expectedStatus != 0 {
		ok = resp.StatusCode == expectedStatus
	}

	res := &HTTPProbeResult{
		OK:         ok,
		StatusCode: resp.StatusCode,
		Body:       snippet,
		LatencyMs:  latencyMs,
	}
	if !ok {
		res.Error = fmt.Sprintf("unexpected HTTP status %d", resp.StatusCode)
	}
	return res, nil
}

// ProbeHTTPWithRetry retries ProbeHTTPDetailed at interval (default 500ms) until timeout or ctx cancellation.
// If abortCheck is non-nil and returns an error before an attempt, retrying stops immediately.
func ProbeHTTPWithRetry(
	ctx context.Context,
	url string,
	expectedStatus int,
	timeout time.Duration,
	interval time.Duration,
	abortCheck func() error,
) *HTTPProbeResult {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	if interval <= 0 {
		interval = 500 * time.Millisecond
	}

	deadline := time.Now().Add(timeout)
	var lastResult *HTTPProbeResult
	attempts := 0

	for {
		if abortCheck != nil {
			if abortErr := abortCheck(); abortErr != nil {
				if lastResult == nil {
					lastResult = &HTTPProbeResult{}
				}
				lastResult.OK = false
				lastResult.Attempts = attempts
				lastResult.Error = abortErr.Error()
				return lastResult
			}
		}

		attempts++
		remaining := time.Until(deadline)
		if remaining <= 0 {
			remaining = 100 * time.Millisecond
		}
		attemptTimeout := 5 * time.Second
		if remaining < attemptTimeout {
			attemptTimeout = remaining
		}

		attemptCtx, cancel := context.WithTimeout(ctx, attemptTimeout)
		res, _ := ProbeHTTPDetailed(attemptCtx, url, expectedStatus)
		cancel()

		if res != nil {
			res.Attempts = attempts
			lastResult = res
			if res.OK {
				return res
			}
		}

		if time.Now().After(deadline) || ctx.Err() != nil {
			break
		}

		sleepDur := interval
		if rem := time.Until(deadline); rem < sleepDur {
			if rem <= 0 {
				break
			}
			sleepDur = rem
		}
		select {
		case <-ctx.Done():
			if lastResult == nil {
				lastResult = &HTTPProbeResult{Error: ctx.Err().Error()}
			}
			lastResult.Attempts = attempts
			return lastResult
		case <-time.After(sleepDur):
		}
	}

	if lastResult == nil {
		lastResult = &HTTPProbeResult{
			OK:       false,
			Attempts: attempts,
			Error:    "HTTP probe timed out before receiving a response",
		}
	}
	return lastResult
}
