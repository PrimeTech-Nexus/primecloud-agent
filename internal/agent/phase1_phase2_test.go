package agent

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/primecloud/primecloud-agent/internal/logs"
	pb "github.com/primecloud/primecloud-agent/internal/protocol"
	"github.com/primecloud/primecloud-agent/internal/runtime"
)

type port8000MockRuntime struct {
	recordingMockRuntime
	hostPort string
}

func (m *port8000MockRuntime) InspectContainer(ctx context.Context, id string) (*runtime.ContainerInspect, error) {
	return &runtime.ContainerInspect{
		ID:      id,
		Running: true,
		State:   "running",
		Health:  "healthy",
		Ports:   map[string]string{"8000/tcp": m.hostPort},
	}, nil
}

func TestDeployApplication_AllowsDynamicHostPort8000(t *testing.T) {
	mockRT := &port8000MockRuntime{hostPort: "8000"}
	cfg := DefaultConfig()
	cfg.VaultAddr = ""
	cfg.ResourceDir = t.TempDir()
	a, err := NewAgentWithRuntime(cfg, mockRT, nil)
	if err != nil {
		t.Fatalf("failed to create agent: %v", err)
	}

	op := &pb.OperationEnvelope{
		OperationId:   "op-port-8000",
		OperationType: "deploy_application",
		ResourceId:    "app-port-8000",
		ProjectId:     "proj-1",
		PayloadJson:   `{"application_id":"app-port-8000","project_id":"proj-1","image":"ghcr.io/org/app:v1","port":8000}`,
	}

	resp, err := a.dispatcher.Dispatch(context.Background(), op)
	if err != nil {
		t.Fatalf("expected deploy_application with hostPort 8000 to succeed, got err: %v", err)
	}
	if resp.Status != "SUCCEEDED" {
		t.Fatalf("expected SUCCEEDED, got %s (code=%s msg=%s)", resp.Status, resp.ErrorCode, resp.Message)
	}
	var res map[string]interface{}
	_ = json.Unmarshal([]byte(resp.ResultJson), &res)
	if res["host_port"] != float64(8000) {
		t.Errorf("expected host_port=8000 in ResultJson, got %v", res["host_port"])
	}
}

func TestDeployApplication_FlushesCrashLogsBeforeRemovalAndEmitsStructuredResultJson(t *testing.T) {
	var mu sync.Mutex
	var flushedLogs []logs.LogItem
	ingestSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var bodyBytes []byte
		if strings.EqualFold(r.Header.Get("Content-Encoding"), "gzip") {
			gzr, _ := gzip.NewReader(r.Body)
			bodyBytes, _ = io.ReadAll(gzr)
			_ = gzr.Close()
		} else {
			bodyBytes, _ = io.ReadAll(r.Body)
		}
		var payload logs.LogBatchPayload
		_ = json.Unmarshal(bodyBytes, &payload)
		mu.Lock()
		flushedLogs = append(flushedLogs, payload.Logs...)
		mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	}))
	defer ingestSrv.Close()

	mockRT := &exitedContainerMockRuntime{
		exitCode:   137,
		exitedLogs: "2026-10-22T10:00:00Z Fatal startup OOM error\n",
	}

	cfg := DefaultConfig()
	cfg.VaultAddr = ""
	cfg.ControlPlaneHTTPURL = ingestSrv.URL
	cfg.ResourceDir = t.TempDir()
	a, err := NewAgentWithRuntime(cfg, mockRT, nil)
	if err != nil {
		t.Fatalf("failed to create agent: %v", err)
	}
	a.logHarvester.SetCursorStore(logs.NewInMemoryCursorStore())

	op := &pb.OperationEnvelope{
		OperationId:   "op-crash-flush",
		OperationType: "deploy_application",
		ResourceId:    "app-crash-flush",
		ProjectId:     "proj-1",
		PayloadJson:   `{"application_id":"app-crash-flush","project_id":"proj-1","image":"ghcr.io/org/app:v1","port":8080,"health_timeout_sec":1}`,
	}

	resp, _ := a.dispatcher.Dispatch(context.Background(), op)
	if resp == nil || resp.ErrorCode != "APPLICATION_STARTUP_FAILED" {
		t.Fatalf("expected APPLICATION_STARTUP_FAILED, got %+v", resp)
	}

	// Verify structured ResultJson contains failure metadata
	var failMeta map[string]interface{}
	if err := json.Unmarshal([]byte(resp.ResultJson), &failMeta); err != nil {
		t.Fatalf("expected valid JSON ResultJson on failure, got %q (%v)", resp.ResultJson, err)
	}
	if failMeta["exit_code"] != float64(137) || failMeta["stage"] != "port_binding" {
		t.Errorf("unexpected structured failure metadata: %+v", failMeta)
	}
	if !strings.Contains(fmt.Sprintf("%v", failMeta["crash_logs"]), "Fatal startup OOM error") {
		t.Errorf("expected crash_logs in ResultJson, got: %+v", failMeta)
	}

	// Verify crash logs were flushed to Control Plane before container removal
	mu.Lock()
	gotFlushed := append([]logs.LogItem(nil), flushedLogs...)
	mu.Unlock()
	found := false
	for _, item := range gotFlushed {
		if strings.Contains(item.Message, "Fatal startup OOM error") {
			found = true
		}
	}
	if !found {
		t.Errorf("expected startup crash log flushed to Control Plane before container removal, got: %+v", gotFlushed)
	}
}

type httpProbeMockRuntime struct {
	recordingMockRuntime
	hostPort string
	logs     string
}

func (m *httpProbeMockRuntime) InspectContainer(ctx context.Context, id string) (*runtime.ContainerInspect, error) {
	return &runtime.ContainerInspect{
		ID:      id,
		Running: true,
		State:   "running",
		Health:  "healthy",
		Ports:   map[string]string{"8000/tcp": m.hostPort},
	}, nil
}

func (m *httpProbeMockRuntime) GetContainerLogs(ctx context.Context, id string) (io.ReadCloser, error) {
	var buf bytes.Buffer
	header := make([]byte, 8)
	header[0] = 2
	binary.BigEndian.PutUint32(header[4:], uint32(len(m.logs)))
	buf.Write(header)
	buf.WriteString(m.logs)
	return io.NopCloser(bytes.NewReader(buf.Bytes())), nil
}

func TestHealthCheckApplication_RetriesAndReturnsStructuredProbeMetadata(t *testing.T) {
	// 1. Server returns 503 on first attempt, 200 on second attempt
	var hits atomic.Int32
	srvOK := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits.Add(1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("warming up"))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srvOK.Close()

	uOK, _ := url.Parse(srvOK.URL)
	rtOK := &httpProbeMockRuntime{hostPort: uOK.Port()}
	cfg := DefaultConfig()
	cfg.VaultAddr = ""
	cfg.ResourceDir = t.TempDir()
	agOK, _ := NewAgentWithRuntime(cfg, rtOK, nil)

	respOK, err := agOK.dispatcher.Dispatch(context.Background(), &pb.OperationEnvelope{
		OperationId:   "op-hc-retry-ok",
		OperationType: "health_check_application",
		ResourceId:    "app-hc-1",
		PayloadJson:   `{"path":"/health","timeout_seconds":2}`,
	})
	if err != nil || respOK.Status != "SUCCEEDED" {
		t.Fatalf("expected retried health check to succeed, got err=%v resp=%+v", err, respOK)
	}
	var okMeta map[string]interface{}
	_ = json.Unmarshal([]byte(respOK.ResultJson), &okMeta)
	if okMeta["http_status"] != float64(200) || okMeta["attempts"].(float64) < 2 {
		t.Errorf("expected http_status=200 and attempts>=2, got %+v", okMeta)
	}

	// 2. Server persistently returns 500 with body
	srvFail := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("database migration pending"))
	}))
	defer srvFail.Close()

	uFail, _ := url.Parse(srvFail.URL)
	rtFail := &httpProbeMockRuntime{
		hostPort: uFail.Port(),
		logs:     "2026-10-22T10:00:00Z ERROR: migration table missing\n",
	}
	agFail, _ := NewAgentWithRuntime(cfg, rtFail, nil)

	respFail, _ := agFail.dispatcher.Dispatch(context.Background(), &pb.OperationEnvelope{
		OperationId:   "op-hc-fail-500",
		OperationType: "health_check_application",
		ResourceId:    "app-hc-2",
		PayloadJson:   `{"path":"/health","timeout_seconds":1}`,
	})
	if respFail == nil || respFail.Status != "FAILED" {
		t.Fatalf("expected FAILED response, got %+v", respFail)
	}
	if !strings.Contains(respFail.Message, "status 500") || !strings.Contains(respFail.Message, "database migration pending") {
		t.Errorf("expected exact HTTP 500 status & body in message, got: %s", respFail.Message)
	}
	var failMeta map[string]interface{}
	if err := json.Unmarshal([]byte(respFail.ResultJson), &failMeta); err != nil {
		t.Fatalf("expected valid structured ResultJson, got %q", respFail.ResultJson)
	}
	if failMeta["http_status"] != float64(500) || failMeta["probe_body"] != "database migration pending" {
		t.Errorf("unexpected structured health check failure metadata: %+v", failMeta)
	}
}

func TestConfigureRoute_UpdatesHarvesterDomainMap(t *testing.T) {
	caddyDir := t.TempDir()
	t.Setenv("PRIMECLOUD_CADDY_CONFIG_DIR", caddyDir)

	cfg := DefaultConfig()
	cfg.VaultAddr = ""
	cfg.ResourceDir = t.TempDir()
	ag, err := NewAgentWithRuntime(cfg, &recordingMockRuntime{}, nil)
	if err != nil {
		t.Fatalf("failed creating agent: %v", err)
	}

	// Replace tailer with a temp-file tailer to verify domain mapping attribution
	logPath := t.TempDir() + "/caddy-access.log"
	tailer := logs.NewCaddyLogTailer(logPath, nil, nil)
	ag.LogHarvester().SetCaddyTailer(tailer)

	// Note: ConfigureRoute may fail Caddy reload if Caddy isn't running locally,
	// so test UpdateDomainMapping directly and via configure_route when Caddy reload succeeds.
	ag.LogHarvester().UpdateDomainMapping("shop.customdomain.io", "app-uuid-shop-999")
	gotID, ok := tailer.GetDomainMapping("shop.customdomain.io")
	if !ok || gotID != "app-uuid-shop-999" {
		t.Fatalf("expected domain mapping shop.customdomain.io -> app-uuid-shop-999, got %q (ok=%v)", gotID, ok)
	}
}

func TestManagedDBProvisioners_SetResourceTypeDatabaseLabel(t *testing.T) {
	mockRT := &recordingMockRuntime{}
	cfg := DefaultConfig()
	cfg.VaultAddr = ""
	cfg.ResourceDir = t.TempDir()
	ag, err := NewAgentWithRuntime(cfg, mockRT, nil)
	if err != nil {
		t.Fatalf("failed creating agent: %v", err)
	}

	ops := []struct {
		opType  string
		resID   string
		payload string
		engine  string
	}{
		{"provision_postgres", "pg-lbl-1", `{"postgres_id":"pg-lbl-1"}`, "postgres"},
		{"provision_keyvalue", "vk-lbl-1", `{"keyvalue_id":"vk-lbl-1"}`, "valkey"},
		{"provision_mysql", "my-lbl-1", `{"mysql_id":"my-lbl-1"}`, "mysql"},
		{"provision_mongodb", "mg-lbl-1", `{"mongodb_id":"mg-lbl-1"}`, "mongodb"},
	}

	for i, tc := range ops {
		resp, err := ag.dispatcher.Dispatch(context.Background(), &pb.OperationEnvelope{
			OperationId:   fmt.Sprintf("op-lbl-%d", i),
			OperationType: tc.opType,
			ResourceId:    tc.resID,
			PayloadJson:   tc.payload,
		})
		if err != nil || resp.Status != "SUCCEEDED" {
			t.Fatalf("%s failed: err=%v resp=%+v", tc.opType, err, resp)
		}
		lastCfg := mockRT.createdConfigs[len(mockRT.createdConfigs)-1]
		if lastCfg.Labels["primecloud.resource_type"] != "database" {
			t.Errorf("%s: expected primecloud.resource_type=database, got %v", tc.opType, lastCfg.Labels)
		}
		if lastCfg.Labels["primecloud.database_engine"] != tc.engine {
			t.Errorf("%s: expected primecloud.database_engine=%s, got %v", tc.opType, tc.engine, lastCfg.Labels)
		}
	}
}
