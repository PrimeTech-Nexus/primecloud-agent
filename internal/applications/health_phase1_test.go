package applications

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/primecloud/primecloud-agent/internal/logs"
	"github.com/primecloud/primecloud-agent/internal/runtime"
)

func makeDockerStderrFrame(payload string) []byte {
	header := make([]byte, 8)
	header[0] = 2
	binary.BigEndian.PutUint32(header[4:], uint32(len(payload)))
	return append(header, []byte(payload)...)
}

type phase1MockRuntime struct {
	mu           sync.Mutex
	inspectFunc  func(call int, id string) (*runtime.ContainerInspect, error)
	inspectCalls int
	logsPayload  []byte
	removedIDs   []string
	eventsOrder  []string
}

func (m *phase1MockRuntime) PullImage(ctx context.Context, imageRef string) error { return nil }
func (m *phase1MockRuntime) PullImageWithAuth(ctx context.Context, imageRef, auth string) error {
	return nil
}
func (m *phase1MockRuntime) CreateContainer(ctx context.Context, cfg *runtime.ContainerConfig, limits *runtime.ResourceLimits, profile *runtime.HardenedIsolationProfile) (string, error) {
	return "cnt-phase1-1", nil
}
func (m *phase1MockRuntime) StartContainer(ctx context.Context, id string) error { return nil }
func (m *phase1MockRuntime) StopContainer(ctx context.Context, id string, timeout *int) error {
	return nil
}
func (m *phase1MockRuntime) RemoveContainer(ctx context.Context, id string, force bool) error {
	m.mu.Lock()
	m.removedIDs = append(m.removedIDs, id)
	m.eventsOrder = append(m.eventsOrder, "remove:"+id)
	m.mu.Unlock()
	return nil
}
func (m *phase1MockRuntime) InspectContainer(ctx context.Context, id string) (*runtime.ContainerInspect, error) {
	m.mu.Lock()
	m.inspectCalls++
	call := m.inspectCalls
	fn := m.inspectFunc
	m.mu.Unlock()
	if fn != nil {
		return fn(call, id)
	}
	return &runtime.ContainerInspect{ID: id, Running: true, Health: "healthy"}, nil
}
func (m *phase1MockRuntime) ListContainers(ctx context.Context, all bool) ([]runtime.ContainerSummary, error) {
	return nil, nil
}
func (m *phase1MockRuntime) GetContainerLogs(ctx context.Context, id string) (io.ReadCloser, error) {
	return io.NopCloser(bytes.NewReader(m.logsPayload)), nil
}
func (m *phase1MockRuntime) GetContainerStats(ctx context.Context, id string) (io.ReadCloser, error) {
	return nil, nil
}
func (m *phase1MockRuntime) ExecContainer(ctx context.Context, id string, cmd, env []string, stdin io.Reader) ([]byte, []byte, int, error) {
	return nil, nil, 0, nil
}
func (m *phase1MockRuntime) Ping(ctx context.Context) error { return nil }
func (m *phase1MockRuntime) Close() error                   { return nil }

func TestExtractContainerCrashLogs_PreservesFullMultilineTraceback(t *testing.T) {
	tb := strings.Join([]string{
		"2026-10-22T10:00:00Z Traceback (most recent call last):",
		`2026-10-22T10:00:00Z   File "/app/main.py", line 42, in boot`,
		"2026-10-22T10:00:00Z     init_database()",
		"2026-10-22T10:00:00Z ImportError: cannot import name 'Settings' from 'app.config'",
	}, "\n") + "\n"

	rt := &phase1MockRuntime{
		logsPayload: makeDockerStderrFrame(tb),
	}

	got := ExtractContainerCrashLogs(context.Background(), rt, "cnt-tb")
	if !strings.Contains(got, "Traceback (most recent call last):") {
		t.Fatalf("expected full traceback header preserved, got:\n%s", got)
	}
	if !strings.Contains(got, `File "/app/main.py", line 42, in boot`) {
		t.Fatalf("expected stack frame preserved, got:\n%s", got)
	}
	if !strings.Contains(got, "ImportError: cannot import name 'Settings'") {
		t.Fatalf("expected exception message preserved, got:\n%s", got)
	}
}

func TestFormatExitReason_RuntimeNeutralAndAllCodes(t *testing.T) {
	// Exit code 3 for Node/Go/Rust should NOT claim ASGI/Uvicorn
	neutral := FormatExitReason(&runtime.ContainerInspect{ExitCode: 3}, "node startup failed")
	if strings.Contains(strings.ToLower(neutral), "uvicorn") || strings.Contains(strings.ToLower(neutral), "asgi") {
		t.Errorf("exit code 3 should be runtime-neutral when uvicorn/gunicorn not present, got: %s", neutral)
	}

	// Exit code 3 WITH uvicorn in logs should mention ASGI/Uvicorn
	uvicorn := FormatExitReason(&runtime.ContainerInspect{ExitCode: 3}, "ERROR: uvicorn failed to import app")
	if !strings.Contains(uvicorn, "Uvicorn") {
		t.Errorf("expected Uvicorn mention when uvicorn appears in logs, got: %s", uvicorn)
	}

	cases := []struct {
		inspect *runtime.ContainerInspect
		wantSub string
	}{
		{&runtime.ContainerInspect{ExitCode: 1}, "code 1"},
		{&runtime.ContainerInspect{ExitCode: 2}, "code 2"},
		{&runtime.ContainerInspect{ExitCode: 126}, "permission denied"},
		{&runtime.ContainerInspect{ExitCode: 127}, "Command not found"},
		{&runtime.ContainerInspect{ExitCode: 134}, "SIGABRT"},
		{&runtime.ContainerInspect{ExitCode: 137, OOMKilled: true}, "OOMKilled"},
		{&runtime.ContainerInspect{ExitCode: 137, OOMKilled: false}, "SIGKILL"},
		{&runtime.ContainerInspect{ExitCode: 139}, "SIGSEGV"},
		{&runtime.ContainerInspect{ExitCode: 143}, "SIGTERM"},
	}
	for _, tc := range cases {
		got := FormatExitReason(tc.inspect, "")
		if !strings.Contains(got, tc.wantSub) {
			t.Errorf("exit code %d (oom=%v): expected %q in %q", tc.inspect.ExitCode, tc.inspect.OOMKilled, tc.wantSub, got)
		}
	}
}

func TestWaitForContainerReady_UnhealthySurfacesHealthLog(t *testing.T) {
	rt := &phase1MockRuntime{
		inspectFunc: func(call int, id string) (*runtime.ContainerInspect, error) {
			return &runtime.ContainerInspect{
				ID:            id,
				Running:       true,
				State:         "running",
				Health:        "unhealthy",
				FailingStreak: 3,
				LastHealthLog: &runtime.HealthLogEntry{
					ExitCode: 7,
					Output:   "curl: (7) Failed to connect to localhost port 8000",
				},
			}, nil
		},
	}

	err := WaitForContainerReady(context.Background(), rt, "cnt-unhealthy", 2*time.Second)
	if err == nil {
		t.Fatal("expected unhealthy error")
	}
	var rErr *ReadinessError
	if !errors.As(err, &rErr) {
		t.Fatalf("expected *ReadinessError, got %T: %v", err, err)
	}
	if !strings.Contains(rErr.HealthLog, "Failed to connect to localhost port 8000") {
		t.Errorf("expected healthcheck output in ReadinessError.HealthLog, got %q", rErr.HealthLog)
	}
	if rErr.FailingStreak != 3 {
		t.Errorf("expected FailingStreak=3, got %d", rErr.FailingStreak)
	}
}

func TestWaitForContainerReady_NoHealthcheckActiveTCPProbeAndStability(t *testing.T) {
	// Start a real TCP listener on 127.0.0.1 ephemeral port
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen: %v", err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	rtHealthy := &phase1MockRuntime{
		inspectFunc: func(call int, id string) (*runtime.ContainerInspect, error) {
			return &runtime.ContainerInspect{
				ID:      id,
				Running: true,
				State:   "running",
				Health:  "", // No Docker HEALTHCHECK
				Ports:   map[string]string{"8000/tcp": fmt.Sprintf("%d", port)},
			}, nil
		},
	}

	if err := WaitForContainerReady(context.Background(), rtHealthy, "cnt-tcp-ok", 2*time.Second); err != nil {
		t.Fatalf("expected TCP probe + stability check to succeed, got: %v", err)
	}
	if rtHealthy.inspectCalls < 2 {
		t.Errorf("expected stability re-inspect (at least 2 inspect calls), got %d", rtHealthy.inspectCalls)
	}

	// Container that runs on poll #1 (0ms) but exits during stability check
	rtImmediateCrash := &phase1MockRuntime{
		logsPayload: makeDockerStderrFrame("2026-10-22T10:00:00Z Fatal startup crash\n"),
		inspectFunc: func(call int, id string) (*runtime.ContainerInspect, error) {
			if call == 1 {
				return &runtime.ContainerInspect{ID: id, Running: true, State: "running", Health: ""}, nil
			}
			return &runtime.ContainerInspect{ID: id, Running: false, State: "exited", ExitCode: 1}, nil
		},
	}

	err = WaitForContainerReady(context.Background(), rtImmediateCrash, "cnt-fast-crash", 2*time.Second)
	if err == nil {
		t.Fatal("expected immediate crash during stability window to be caught")
	}
	if !strings.Contains(err.Error(), "code 1") || !strings.Contains(err.Error(), "Fatal startup crash") {
		t.Errorf("expected exit code 1 and crash logs, got: %v", err)
	}
}

func TestProbeHTTPWithRetry_RetriesAndCapturesDetails(t *testing.T) {
	// 1. Fails with 503 twice, then returns 200
	var hits atomic.Int32
	srvRecover := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := hits.Add(1)
		if n < 3 {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("booting up"))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer srvRecover.Close()

	res := ProbeHTTPWithRetry(context.Background(), srvRecover.URL, 0, 2*time.Second, 50*time.Millisecond, nil)
	if !res.OK || res.StatusCode != 200 || res.Attempts != 3 {
		t.Fatalf("expected recovery on attempt 3 with 200, got %+v", res)
	}

	// 2. Persistently returns 500 with sensitive body
	srvFail := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("DB error: redis://default:myRedisSecret99@cache:6379 " + strings.Repeat("A", 600)))
	}))
	defer srvFail.Close()

	failRes := ProbeHTTPWithRetry(context.Background(), srvFail.URL, 0, 180*time.Millisecond, 50*time.Millisecond, nil)
	if failRes.OK {
		t.Fatal("expected 500 probe to fail")
	}
	if failRes.StatusCode != 500 {
		t.Errorf("expected StatusCode=500, got %d", failRes.StatusCode)
	}
	if failRes.Attempts < 2 {
		t.Errorf("expected retry attempts >= 2, got %d", failRes.Attempts)
	}
	if strings.Contains(failRes.Body, "myRedisSecret99") {
		t.Errorf("secret leaked in ProbeBody: %s", failRes.Body)
	}
	if len(failRes.Body) > MaxProbeBodySnippetBytes {
		t.Errorf("expected ProbeBody <= %d bytes, got %d", MaxProbeBodySnippetBytes, len(failRes.Body))
	}
}

func TestDeployer_FlushesCrashLogsBeforeRemovingHealthFailedContainer(t *testing.T) {
	var ingestedLogs []logs.LogItem
	var mu sync.Mutex
	var order []string

	ingestSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var bodyBytes []byte
		if strings.EqualFold(r.Header.Get("Content-Encoding"), "gzip") {
			gzr, err := gzip.NewReader(r.Body)
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			bodyBytes, _ = io.ReadAll(gzr)
			_ = gzr.Close()
		} else {
			bodyBytes, _ = io.ReadAll(r.Body)
		}
		var payload logs.LogBatchPayload
		_ = json.Unmarshal(bodyBytes, &payload)
		mu.Lock()
		ingestedLogs = append(ingestedLogs, payload.Logs...)
		order = append(order, "ingest_flush")
		mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"status":"persisted"}`))
	}))
	defer ingestSrv.Close()

	rt := &phase1MockRuntime{
		logsPayload: makeDockerStderrFrame("2026-10-22T10:00:00Z ModuleNotFoundError: No module named 'fastapi'\n"),
		inspectFunc: func(call int, id string) (*runtime.ContainerInspect, error) {
			return &runtime.ContainerInspect{
				ID:       id,
				Running:  false,
				State:    "exited",
				ExitCode: 1,
			}, nil
		},
	}

	harvester := logs.NewHarvesterWithAuth(rt, ingestSrv.URL, "test-key", "node-1", 50, time.Second, nil)
	harvester.SetCursorStore(logs.NewInMemoryCursorStore())

	deployer := NewDeployer(rt, nil, nil)
	deployer.SetLogHarvester(harvester)

	_, err := deployer.Deploy(context.Background(), "proj-1", "env-1", "app-crash-1", "dep-crash-1", `{"image":"ghcr.io/org/app:v1","health_timeout_sec":1}`)
	if err == nil {
		t.Fatal("expected Deploy to fail when container exits prematurely")
	}

	// Verify failed container was cleaned up
	rt.mu.Lock()
	removed := append([]string(nil), rt.removedIDs...)
	rt.mu.Unlock()
	if len(removed) != 1 || removed[0] != "cnt-phase1-1" {
		t.Fatalf("expected orphaned failed container cnt-phase1-1 to be removed, got %v", removed)
	}

	// Verify crash logs reached Control Plane before removal
	mu.Lock()
	gotLogs := append([]logs.LogItem(nil), ingestedLogs...)
	mu.Unlock()
	foundCrash := false
	foundDeployStage := false
	for _, item := range gotLogs {
		if strings.Contains(item.Message, "ModuleNotFoundError") {
			foundCrash = true
		}
		if item.ResourceType == logs.ResourceTypeDeployment && item.Stream == logs.StreamSystem && item.DeploymentID == "dep-crash-1" {
			foundDeployStage = true
		}
	}
	if !foundCrash {
		t.Errorf("expected startup crash log to be flushed to /v1/monitoring/ingest/logs, got: %+v", gotLogs)
	}
	if !foundDeployStage {
		t.Errorf("expected structured deploy-stage system logs correlated to dep-crash-1, got: %+v", gotLogs)
	}
}
