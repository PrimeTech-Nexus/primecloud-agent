package logs

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	agentruntime "github.com/primecloud/primecloud-agent/internal/runtime"
)

func TestStripANSI(t *testing.T) {
	in := "\x1b[32mINFO\x1b[0m: \x1b[1;36mServer started\x1b[0m \x1b]0;Window Title\x07on :8000"
	got := StripANSI(in)
	want := "INFO: Server started on :8000"
	if got != want {
		t.Errorf("StripANSI mismatch:\ngot:  %q\nwant: %q", got, want)
	}

	plain := "plain log line without escapes"
	if StripANSI(plain) != plain {
		t.Errorf("expected plain text unchanged")
	}
}

func TestParseStructuredAppLog(t *testing.T) {
	raw := `{"level":"warn","message":"Slow query detected","req_id":"0192a3f4-5678-7123-8abc-def012345678","status":200,"method":"POST","path":"/api/orders","duration_ms":812.5,"db_url":"redis://default:supersecret@10.0.0.5:6379","password":"topSecretValue"}`
	msg, sev, fields, ok := ParseStructuredAppLog(raw)
	if !ok {
		t.Fatal("expected ParseStructuredAppLog to return ok=true")
	}
	if msg != "Slow query detected" {
		t.Errorf("expected msg 'Slow query detected', got %q", msg)
	}
	if sev != SeverityWarn {
		t.Errorf("expected severity WARN, got %q", sev)
	}
	if fields["request_id"] != "0192a3f4-5678-7123-8abc-def012345678" {
		t.Errorf("expected request_id extracted from req_id, got %v", fields["request_id"])
	}
	if fields["status_code"] != float64(200) {
		t.Errorf("expected status_code=200, got %v", fields["status_code"])
	}
	if fields["method"] != "POST" || fields["path"] != "/api/orders" {
		t.Errorf("expected method/path extracted, got method=%v path=%v", fields["method"], fields["path"])
	}
	if fields["duration_ms"] != 812.5 {
		t.Errorf("expected duration_ms=812.5, got %v", fields["duration_ms"])
	}
	// Verify secrets inside JSON fields were redacted
	if strings.Contains(fmt.Sprintf("%v", fields["db_url"]), "supersecret") {
		t.Errorf("redis password leaked in structured fields: %v", fields["db_url"])
	}
	if fields["password"] == "topSecretValue" {
		t.Errorf("password field leaked in structured fields: %v", fields["password"])
	}

	// Test numeric Pino level (50 = ERROR) and x-prime-request-id
	pino := `{"level":50,"msg":"Unhandled route error","x-prime-request-id":"req-pino-99","error":"timeout"}`
	pMsg, pSev, pFields, pOK := ParseStructuredAppLog(pino)
	if !pOK || pSev != SeverityError || pMsg != "Unhandled route error" || pFields["request_id"] != "req-pino-99" || pFields["error"] != "timeout" {
		t.Errorf("unexpected pino parse: ok=%v sev=%q msg=%q fields=%+v", pOK, pSev, pMsg, pFields)
	}
}

func TestSmartSeverityInference_StderrNotBlanketError(t *testing.T) {
	ts := "2026-10-20T12:00:00Z"
	cases := []struct {
		name     string
		stream   byte
		line     string
		wantSev  string
		wantStrm string
	}{
		{"uvicorn_info_on_stderr", 2, "INFO:     Uvicorn running on http://0.0.0.0:8000 (Press CTRL+C to quit)", SeverityInfo, StreamStderr},
		{"gunicorn_info_on_stderr", 2, "[2026-10-20 12:00:00 +0000] [1] [INFO] Starting gunicorn 21.2.0", SeverityInfo, StreamStderr},
		{"go_stdlog_on_stderr", 2, "2026/10/20 12:00:00 Server listening on :8080", SeverityInfo, StreamStderr},
		{"nginx_notice_on_stderr", 2, "2026/10/20 12:00:00 [notice] 1#1: start worker processes", SeverityInfo, StreamStderr},
		{"explicit_warn_on_stderr", 2, "WARNING: connection pool near capacity", SeverityWarn, StreamStderr},
		{"explicit_error_on_stderr", 2, "ERROR: database connection refused", SeverityError, StreamStderr},
		{"explicit_fatal_on_stderr", 2, "FATAL: cannot bind port 8000", SeverityFatal, StreamStderr},
		{"explicit_debug_on_stdout", 1, "DEBUG: cache miss for key user:42", SeverityDebug, StreamStdout},
		{"ansi_colored_info_on_stderr", 2, "\x1b[32mINFO\x1b[0m: Application startup complete.", SeverityInfo, StreamStderr},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			frame := makeDockerFrame(tc.stream, ts+" "+tc.line+"\n")
			items, err := DemuxDockerLogStream(bytes.NewReader(frame), StreamStdout)
			if err != nil {
				t.Fatalf("demux failed: %v", err)
			}
			if len(items) != 1 {
				t.Fatalf("expected 1 item, got %d", len(items))
			}
			if items[0].Stream != tc.wantStrm {
				t.Errorf("expected stream %q, got %q", tc.wantStrm, items[0].Stream)
			}
			if items[0].Severity != tc.wantSev {
				t.Errorf("expected severity %q for %q, got %q", tc.wantSev, tc.line, items[0].Severity)
			}
		})
	}
}

func TestAggregateMultilineItems_ExpandedLanguagesAnd16KBCap(t *testing.T) {
	ts := time.Now().UTC()

	// 1. Rust panic
	rustItems := []LogItem{
		{Stream: StreamStderr, Severity: SeverityError, Message: "thread 'main' panicked at 'index out of bounds: the len is 3 but the index is 5', src/main.rs:14:9", Timestamp: &ts},
		{Stream: StreamStderr, Severity: SeverityInfo, Message: "stack backtrace:", Timestamp: &ts},
		{Stream: StreamStderr, Severity: SeverityInfo, Message: "   0: rust_begin_unwind", Timestamp: &ts},
		{Stream: StreamStderr, Severity: SeverityInfo, Message: "             at /rustc/src/library/std/src/panicking.rs:584:5", Timestamp: &ts},
		{Stream: StreamStdout, Severity: SeverityInfo, Message: "Next unrelated log", Timestamp: &ts},
	}
	rustAgg := AggregateMultilineItems(rustItems)
	if len(rustAgg) != 2 || rustAgg[0].StructuredData["is_multiline"] != true || rustAgg[0].StructuredData["line_count"] != 4 {
		t.Fatalf("expected Rust panic grouped into 4 lines + 1 trailing, got %+v", rustAgg)
	}

	// 2. Java / JVM stack trace
	javaItems := []LogItem{
		{Stream: StreamStderr, Severity: SeverityError, Message: `Exception in thread "main" java.lang.NullPointerException: Cannot invoke "User.getId()"`, Timestamp: &ts},
		{Stream: StreamStderr, Severity: SeverityInfo, Message: "\tat com.acme.OrderService.process(OrderService.java:42)", Timestamp: &ts},
		{Stream: StreamStderr, Severity: SeverityInfo, Message: "Caused by: java.sql.SQLException: Connection closed", Timestamp: &ts},
		{Stream: StreamStderr, Severity: SeverityInfo, Message: "\t... 12 more", Timestamp: &ts},
		{Stream: StreamStdout, Severity: SeverityInfo, Message: "Request finished", Timestamp: &ts},
	}
	javaAgg := AggregateMultilineItems(javaItems)
	if len(javaAgg) != 2 || javaAgg[0].StructuredData["line_count"] != 4 {
		t.Fatalf("expected Java stack trace grouped into 4 lines + 1 trailing, got %+v", javaAgg)
	}

	// 3. Ruby stack trace
	rubyItems := []LogItem{
		{Stream: StreamStderr, Severity: SeverityError, Message: "/app/server.rb:18:in `handle': undefined method `id' for nil:NilClass (NoMethodError)", Timestamp: &ts},
		{Stream: StreamStderr, Severity: SeverityInfo, Message: "\tfrom /app/router.rb:44:in `dispatch'", Timestamp: &ts},
		{Stream: StreamStderr, Severity: SeverityInfo, Message: "\tfrom /app/main.rb:9:in `<main>'", Timestamp: &ts},
		{Stream: StreamStdout, Severity: SeverityInfo, Message: "Worker alive", Timestamp: &ts},
	}
	rubyAgg := AggregateMultilineItems(rubyItems)
	if len(rubyAgg) != 2 || rubyAgg[0].StructuredData["line_count"] != 3 {
		t.Fatalf("expected Ruby stack trace grouped into 3 lines + 1 trailing, got %+v", rubyAgg)
	}

	// 4. PHP Fatal error
	phpItems := []LogItem{
		{Stream: StreamStderr, Severity: SeverityError, Message: "PHP Fatal error: Uncaught DivisionByZeroError: Division by zero in /var/www/index.php:12", Timestamp: &ts},
		{Stream: StreamStderr, Severity: SeverityInfo, Message: "Stack trace:", Timestamp: &ts},
		{Stream: StreamStderr, Severity: SeverityInfo, Message: "#0 /var/www/app.php(30): calculate()", Timestamp: &ts},
		{Stream: StreamStderr, Severity: SeverityInfo, Message: "  thrown in /var/www/index.php on line 12", Timestamp: &ts},
		{Stream: StreamStdout, Severity: SeverityInfo, Message: "FPM ready", Timestamp: &ts},
	}
	phpAgg := AggregateMultilineItems(phpItems)
	if len(phpAgg) != 2 || phpAgg[0].StructuredData["line_count"] != 4 {
		t.Fatalf("expected PHP stack trace grouped into 4 lines + 1 trailing, got %+v", phpAgg)
	}

	// 5. .NET exception
	dotnetItems := []LogItem{
		{Stream: StreamStderr, Severity: SeverityError, Message: "Unhandled exception. System.InvalidOperationException: Sequence contains no elements", Timestamp: &ts},
		{Stream: StreamStderr, Severity: SeverityInfo, Message: "   at System.Linq.ThrowHelper.ThrowNoElementsException()", Timestamp: &ts},
		{Stream: StreamStderr, Severity: SeverityInfo, Message: "   at MyApp.Program.Main(String[] args) in /src/Program.cs:line 22", Timestamp: &ts},
		{Stream: StreamStdout, Severity: SeverityInfo, Message: "Normal log", Timestamp: &ts},
	}
	dotnetAgg := AggregateMultilineItems(dotnetItems)
	if len(dotnetAgg) != 2 || dotnetAgg[0].StructuredData["line_count"] != 3 {
		t.Fatalf("expected .NET stack trace grouped into 3 lines + 1 trailing, got %+v", dotnetAgg)
	}

	// 6. Strict 16 KB cap on raw_traceback
	hugeItems := []LogItem{
		{Stream: StreamStderr, Severity: SeverityError, Message: "Traceback (most recent call last):", Timestamp: &ts},
	}
	for i := 0; i < 300; i++ {
		hugeItems = append(hugeItems, LogItem{
			Stream:    StreamStderr,
			Severity:  SeverityError,
			Message:   fmt.Sprintf("  File \"/app/deep_module_%03d.py\", line %d, in frame_%s", i, i, strings.Repeat("x", 80)),
			Timestamp: &ts,
		})
	}
	hugeItems = append(hugeItems, LogItem{
		Stream:    StreamStderr,
		Severity:  SeverityError,
		Message:   "RecursionError: maximum recursion depth exceeded",
		Timestamp: &ts,
	})
	hugeAgg := AggregateMultilineItems(hugeItems)
	if len(hugeAgg) != 1 {
		t.Fatalf("expected 1 aggregated traceback, got %d", len(hugeAgg))
	}
	rawTb, _ := hugeAgg[0].StructuredData["raw_traceback"].(string)
	if len(rawTb) > MaxRawTracebackBytes {
		t.Fatalf("expected raw_traceback <= %d bytes, got %d", MaxRawTracebackBytes, len(rawTb))
	}
	if !strings.HasSuffix(rawTb, "... [truncated]") {
		t.Errorf("expected truncation suffix on oversized traceback")
	}
}

func TestRedactSecrets_AllDatabaseSchemesAndStructuredData(t *testing.T) {
	urls := []string{
		"redis://default:redisPass99@pc-vk-1:6379/0",
		"valkey://admin:valkeyPass88@pc-vk-2:6379",
		"mysql://appuser:mysqlPass77@pc-my-1:3306/appdb",
		"mongodb://mongouser:mongoPass66@pc-mg-1:27017/mydb",
		"mongodb+srv://srvuser:srvPass55@cluster.example.com/mydb",
		"postgresql://pguser:pgPass44@pc-pg-1:5432/pgdb",
	}
	for _, u := range urls {
		red := RedactSecrets("connecting to " + u)
		for _, secret := range []string{"redisPass99", "valkeyPass88", "mysqlPass77", "mongoPass66", "srvPass55", "pgPass44"} {
			if strings.Contains(red, secret) {
				t.Errorf("secret %q leaked in RedactSecrets(%q) -> %q", secret, u, red)
			}
		}
	}

	h := NewHarvester(nil, "http://localhost:59999", 50, time.Second, nil)
	h.EnqueueLog(LogItem{
		ResourceID: "app-redact",
		Message:    "connected",
		StructuredData: map[string]interface{}{
			"password": "plainPassword123",
			"nested": map[string]interface{}{
				"redis_uri": "redis://default:nestedRedisSecret@cache:6379",
				"tokens":    []string{"bearer abcdef123456"},
			},
		},
	})

	h.mu.Lock()
	sd := h.buffer[0].StructuredData
	h.mu.Unlock()

	if sd["password"] == "plainPassword123" {
		t.Errorf("top-level password not redacted in StructuredData: %v", sd["password"])
	}
	nested := sd["nested"].(map[string]interface{})
	if strings.Contains(nested["redis_uri"].(string), "nestedRedisSecret") {
		t.Errorf("nested redis_uri password not redacted: %v", nested["redis_uri"])
	}
	toks := nested["tokens"].([]string)
	if strings.Contains(toks[0], "abcdef123456") {
		t.Errorf("nested slice bearer token not redacted: %v", toks[0])
	}
}

func TestClassifyContainer_ManagedDBLabelsAndPrefixes(t *testing.T) {
	cases := []struct {
		name         string
		cnt          agentruntime.ContainerSummary
		wantResID    string
		wantResType  string
	}{
		{
			name: "explicit_database_label_postgres",
			cnt: agentruntime.ContainerSummary{
				ID:    "c1",
				Names: []string{"/pc-pg-pg123"},
				Labels: map[string]string{
					"primecloud.resource_id":     "pg123",
					"primecloud.resource_type":   "database",
					"primecloud.database_engine": "postgres",
				},
			},
			wantResID:   "pg123",
			wantResType: ResourceTypeDatabase,
		},
		{
			name: "existing_running_postgres_without_resource_type_label",
			cnt: agentruntime.ContainerSummary{
				ID:    "c2",
				Names: []string{"/pc-pg-legacy-pg-id"},
				Labels: map[string]string{
					"primecloud.resource_id": "legacy-pg-id",
					"primecloud.managed":     "true",
				},
			},
			wantResID:   "legacy-pg-id",
			wantResType: ResourceTypeDatabase,
		},
		{
			name: "existing_running_valkey_with_resource_id_only",
			cnt: agentruntime.ContainerSummary{
				ID:    "c3",
				Names: []string{"/pc-vk-valkey-uuid"},
				Labels: map[string]string{
					"primecloud.resource_id": "valkey-uuid",
				},
			},
			wantResID:   "valkey-uuid",
			wantResType: ResourceTypeDatabase,
		},
		{
			name: "existing_running_mysql_with_resource_id_only",
			cnt: agentruntime.ContainerSummary{
				ID:    "c4",
				Names: []string{"/pc-my-mysql-uuid"},
				Labels: map[string]string{
					"primecloud.resource_id": "mysql-uuid",
				},
			},
			wantResID:   "mysql-uuid",
			wantResType: ResourceTypeDatabase,
		},
		{
			name: "existing_running_mongodb_with_resource_id_only",
			cnt: agentruntime.ContainerSummary{
				ID:    "c5",
				Names: []string{"/pc-mg-mongo-uuid"},
				Labels: map[string]string{
					"primecloud.resource_id": "mongo-uuid",
				},
			},
			wantResID:   "mongo-uuid",
			wantResType: ResourceTypeDatabase,
		},
		{
			name: "application_container",
			cnt: agentruntime.ContainerSummary{
				ID:    "c6",
				Names: []string{"/pc-app-web-1"},
				Labels: map[string]string{
					"primecloud.resource_id":   "web-1",
					"primecloud.resource_type": "application",
				},
			},
			wantResID:   "web-1",
			wantResType: ResourceTypeApplication,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rid, _, rtype := ClassifyContainer(tc.cnt)
			if rid != tc.wantResID {
				t.Errorf("expected resourceID %q, got %q", tc.wantResID, rid)
			}
			if rtype != tc.wantResType {
				t.Errorf("expected resourceType %q, got %q", tc.wantResType, rtype)
			}
		})
	}
}

type mockFollowerRuntime struct {
	mockRuntime
	mu          sync.Mutex
	streamPipes map[string]*io.PipeReader
}

func (m *mockFollowerRuntime) StreamContainerLogs(ctx context.Context, containerID string, since string) (io.ReadCloser, error) {
	m.mu.Lock()
	pr, ok := m.streamPipes[containerID]
	m.mu.Unlock()
	if !ok {
		return io.NopCloser(bytes.NewReader(nil)), nil
	}
	return pr, nil
}

func TestContainerStreamManager_LiveFollowAndChronologicalInterleaving(t *testing.T) {
	pr, pw := io.Pipe()
	mockRT := &mockFollowerRuntime{
		mockRuntime: mockRuntime{
			containers: []agentruntime.ContainerSummary{
				{
					ID:    "cnt-stream-1",
					Names: []string{"/pc-app-live"},
					State: "running",
					Labels: map[string]string{
						"primecloud.resource_id":   "app-live-1",
						"primecloud.deployment_id": "dep-live-1",
					},
				},
			},
		},
		streamPipes: map[string]*io.PipeReader{
			"cnt-stream-1": pr,
		},
	}

	h := NewHarvester(mockRT, "http://localhost:59999", 50, time.Second, nil)
	mgr := NewContainerStreamManager(mockRT, h, 50*time.Millisecond, nil)
	mgr.multilineDelay = 30 * time.Millisecond

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	mgr.ReconcileOnce(ctx)
	if mgr.ActiveStreamCount() != 1 {
		t.Fatalf("expected 1 active stream, got %d", mgr.ActiveStreamCount())
	}

	// Write interleaved stdout -> stderr -> stdout frames
	_, _ = pw.Write(makeDockerFrame(1, "2026-10-22T10:00:01Z First stdout message\n"))
	_, _ = pw.Write(makeDockerFrame(2, "2026-10-22T10:00:02Z INFO: Uvicorn running on stderr\n"))
	_, _ = pw.Write(makeDockerFrame(1, "2026-10-22T10:00:03Z Third stdout message\n"))
	_ = pw.Close()

	// Wait for stream goroutine to drain cleanly
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		h.mu.Lock()
		n := len(h.buffer)
		h.mu.Unlock()
		if n >= 3 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	mgr.StopAll()

	h.mu.Lock()
	items := append([]LogItem(nil), h.buffer...)
	h.mu.Unlock()

	if len(items) != 3 {
		t.Fatalf("expected 3 streamed items, got %d: %+v", len(items), items)
	}
	if items[0].Message != "First stdout message" || items[0].Stream != StreamStdout {
		t.Errorf("unexpected item 0: %+v", items[0])
	}
	if items[1].Message != "INFO: Uvicorn running on stderr" || items[1].Stream != StreamStderr || items[1].Severity != SeverityInfo {
		t.Errorf("expected chronological interleaved stderr INFO item 1, got: %+v", items[1])
	}
	if items[2].Message != "Third stdout message" || items[2].Stream != StreamStdout {
		t.Errorf("unexpected item 2: %+v", items[2])
	}
}

func TestHarvester_GzipMicroBatchingConcurrentDrainAndDeployLogs(t *testing.T) {
	var totalReceived int32
	var requestCount int32
	var gzipCount int32

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&requestCount, 1)
		if strings.EqualFold(r.Header.Get("Content-Encoding"), "gzip") {
			atomic.AddInt32(&gzipCount, 1)
		}
		body, err := decodeTestRequestBody(r)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var payload LogBatchPayload
		if err := json.Unmarshal(body, &payload); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		atomic.AddInt32(&totalReceived, int32(len(payload.Logs)))
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"status":"persisted"}`))
	}))
	defer server.Close()

	h := NewHarvesterWithAuth(nil, server.URL, "agent-key", "node-1", 250, 5*time.Second, nil)

	// Emit deploy-stage system log + 700 regular logs (should drain in 3 concurrent batches: 250 + 250 + 201)
	h.EmitDeployLog("app-deploy-1", "dep-1", "cnt-1", "image_pull", SeverityInfo, "Pulling image", map[string]interface{}{"image": "app:v1"})
	for i := 0; i < 700; i++ {
		h.EnqueueLog(LogItem{
			ResourceID: "app-deploy-1",
			Message:    fmt.Sprintf("high throughput line %d", i),
		})
	}

	if err := h.DrainBatches(context.Background()); err != nil {
		t.Fatalf("DrainBatches failed: %v", err)
	}

	if got := atomic.LoadInt32(&totalReceived); got != 701 {
		t.Fatalf("expected 701 total logs ingested, got %d", got)
	}
	if got := atomic.LoadInt32(&requestCount); got != 3 {
		t.Errorf("expected 3 concurrent batches (250+250+201), got %d", got)
	}
	if got := atomic.LoadInt32(&gzipCount); got != 3 {
		t.Errorf("expected all 3 requests gzip-compressed, got %d", got)
	}
}

func TestCaddyLogTailer_DurableOffsetAcrossRestartAndDynamicDomainMap(t *testing.T) {
	tmpDir := t.TempDir()
	logPath := filepath.Join(tmpDir, "caddy-access.log")
	cursorPath := filepath.Join(tmpDir, "cursors.json")

	store1 := NewFileCursorStore(cursorPath, 100, nil)
	tailer1 := NewCaddyLogTailer(logPath, nil, nil)
	tailer1.SetCursorStore(store1)
	tailer1.UpdateDomainMapping("custom.example.com", "app-uuid-custom-777")

	line1 := `{"level":"info","request":{"method":"GET","host":"custom.example.com","uri":"/v1/ping"},"status":200}` + "\n"
	if err := os.WriteFile(logPath, []byte(line1), 0644); err != nil {
		t.Fatalf("failed to write access log: %v", err)
	}

	items1, err := tailer1.DrainNewLogs()
	if err != nil {
		t.Fatalf("drain 1 failed: %v", err)
	}
	if len(items1) != 1 {
		t.Fatalf("expected 1 item, got %d", len(items1))
	}
	if items1[0].ResourceID != "app-uuid-custom-777" {
		t.Errorf("expected custom domain attributed to app-uuid-custom-777, got %q", items1[0].ResourceID)
	}

	// Simulate agent restart: reload cursor store from disk into a fresh CaddyLogTailer
	store2 := NewFileCursorStore(cursorPath, 100, nil)
	if err := store2.Load(); err != nil {
		t.Fatalf("failed reloading cursor store: %v", err)
	}
	tailer2 := NewCaddyLogTailer(logPath, nil, nil)
	tailer2.SetCursorStore(store2)
	tailer2.UpdateDomainMapping("custom.example.com", "app-uuid-custom-777")

	// Must NOT replay line1 after restart!
	itemsAfterRestart, err := tailer2.DrainNewLogs()
	if err != nil {
		t.Fatalf("drain after restart failed: %v", err)
	}
	if len(itemsAfterRestart) != 0 {
		t.Fatalf("expected 0 replayed items after restart, got %d", len(itemsAfterRestart))
	}

	// Append line2 -> only line2 should be read!
	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		t.Fatalf("failed opening access log for append: %v", err)
	}
	line2 := `{"level":"info","request":{"method":"POST","host":"custom.example.com","uri":"/v1/orders"},"status":201}` + "\n"
	_, _ = f.WriteString(line2)
	_ = f.Close()

	items2, err := tailer2.DrainNewLogs()
	if err != nil {
		t.Fatalf("drain 2 failed: %v", err)
	}
	if len(items2) != 1 {
		t.Fatalf("expected 1 new item after append, got %d", len(items2))
	}
	if !strings.Contains(items2[0].Message, "/v1/orders") {
		t.Errorf("expected /v1/orders log, got %q", items2[0].Message)
	}
}
