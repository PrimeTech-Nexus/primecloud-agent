package runtime

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type mockEventsRuntime struct {
	mu       sync.Mutex
	inspects map[string]*ContainerInspect
	logs     map[string]string
	eventCh  chan ContainerEvent
	errCh    chan error
}

func (m *mockEventsRuntime) PullImage(ctx context.Context, imageRef string) error { return nil }
func (m *mockEventsRuntime) PullImageWithAuth(ctx context.Context, imageRef, auth string) error {
	return nil
}
func (m *mockEventsRuntime) CreateContainer(ctx context.Context, cfg *ContainerConfig, limits *ResourceLimits, profile *HardenedIsolationProfile) (string, error) {
	return "", nil
}
func (m *mockEventsRuntime) StartContainer(ctx context.Context, id string) error { return nil }
func (m *mockEventsRuntime) StopContainer(ctx context.Context, id string, timeout *int) error {
	return nil
}
func (m *mockEventsRuntime) RemoveContainer(ctx context.Context, id string, force bool) error {
	return nil
}
func (m *mockEventsRuntime) InspectContainer(ctx context.Context, id string) (*ContainerInspect, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if insp, ok := m.inspects[id]; ok {
		return insp, nil
	}
	return nil, nil
}
func (m *mockEventsRuntime) ListContainers(ctx context.Context, all bool) ([]ContainerSummary, error) {
	return nil, nil
}
func (m *mockEventsRuntime) GetContainerLogs(ctx context.Context, id string) (io.ReadCloser, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return io.NopCloser(bytes.NewBufferString(m.logs[id])), nil
}
func (m *mockEventsRuntime) GetContainerStats(ctx context.Context, id string) (io.ReadCloser, error) {
	return nil, nil
}
func (m *mockEventsRuntime) ExecContainer(ctx context.Context, id string, cmd, env []string, stdin io.Reader) ([]byte, []byte, int, error) {
	return nil, nil, 0, nil
}
func (m *mockEventsRuntime) Ping(ctx context.Context) error { return nil }
func (m *mockEventsRuntime) Close() error                   { return nil }
func (m *mockEventsRuntime) SubscribeContainerEvents(ctx context.Context) (<-chan ContainerEvent, <-chan error) {
	return m.eventCh, m.errCh
}

type minimalNoEventsRuntime struct {
	ContainerRuntime
}

func TestEventsWatcher_OOMUnhealthyAndCrashLoop(t *testing.T) {
	var mu sync.Mutex
	var receivedEvents []IngestEventPayload
	var receivedAuthKeys []string
	var sysLogs []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/monitoring/ingest/events" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		var ev IngestEventPayload
		_ = json.NewDecoder(r.Body).Decode(&ev)
		mu.Lock()
		receivedEvents = append(receivedEvents, ev)
		receivedAuthKeys = append(receivedAuthKeys, r.Header.Get("X-Agent-Key"))
		mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	rt := &mockEventsRuntime{
		inspects: map[string]*ContainerInspect{
			"cnt-oom-1": {
				ID:           "cnt-oom-1",
				Name:         "/pc-app-oom",
				ExitCode:     137,
				OOMKilled:    true,
				RestartCount: 1,
				Labels: map[string]string{
					"primecloud.managed":       "true",
					"primecloud.resource_id":   "app-oom-1",
					"primecloud.deployment_id": "dep-oom-1",
				},
			},
			"cnt-unhealthy-1": {
				ID:            "cnt-unhealthy-1",
				Name:          "/pc-pg-db-1",
				Health:        "unhealthy",
				FailingStreak: 4,
				LastHealthLog: &HealthLogEntry{ExitCode: 1, Output: "pg_isready: no response"},
				Labels: map[string]string{
					"primecloud.managed":       "true",
					"primecloud.resource_id":   "db-1",
					"primecloud.resource_type": "database",
				},
			},
			"cnt-loop-1": {
				ID:           "cnt-loop-1",
				Name:         "/pc-app-crasher",
				ExitCode:     1,
				RestartCount: 3,
				StateError:   "process crashed",
				Labels: map[string]string{
					"primecloud.managed":     "true",
					"primecloud.resource_id": "app-crasher-1",
				},
			},
			"cnt-unmanaged": {
				ID:       "cnt-unmanaged",
				Name:     "/some-other-container",
				ExitCode: 1,
				Labels:   map[string]string{},
			},
		},
		logs: map[string]string{
			"cnt-oom-1":       "Allocating memory...\nOut of memory with redis://default:secretPass@host:6379\n",
			"cnt-unhealthy-1": "FATAL: database system is starting up\n",
			"cnt-loop-1":      "panic: nil pointer dereference\n",
		},
	}

	watcher := NewEventsWatcher(EventsWatcherConfig{
		Runtime:         rt,
		ControlPlaneURL: srv.URL,
		AgentKey:        "secret-agent-key",
		NodeID:          "node-01",
		SystemLogSink: func(resourceType, resourceID, deploymentID, containerID, severity, message string, structuredData map[string]interface{}, ts time.Time) {
			mu.Lock()
			sysLogs = append(sysLogs, resourceType+":"+resourceID+":"+severity+":"+message)
			mu.Unlock()
		},
	})

	now := time.Now().UTC()

	// 1. Unmanaged container must be ignored
	watcher.HandleEvent(context.Background(), ContainerEvent{
		ContainerID: "cnt-unmanaged",
		Action:      "die",
		Time:        now,
		Attributes:  map[string]string{"exitCode": "1"},
	})

	// 2. OOM event
	watcher.HandleEvent(context.Background(), ContainerEvent{
		ContainerID: "cnt-oom-1",
		Action:      "oom",
		Time:        now,
	})

	// 3. Unhealthy database event
	watcher.HandleEvent(context.Background(), ContainerEvent{
		ContainerID: "cnt-unhealthy-1",
		Action:      "health_status: unhealthy",
		Time:        now.Add(1 * time.Second),
	})

	// 4. Three non-zero exits within 5 min -> triggers CONTAINER_CRASH_LOOP on 3rd exit
	for i := 0; i < 3; i++ {
		watcher.HandleEvent(context.Background(), ContainerEvent{
			ContainerID: "cnt-loop-1",
			Action:      "die",
			Time:        now.Add(time.Duration(10+i*10) * time.Second),
			Attributes:  map[string]string{"exitCode": "1"},
		})
	}

	mu.Lock()
	eventsCopy := append([]IngestEventPayload(nil), receivedEvents...)
	keysCopy := append([]string(nil), receivedAuthKeys...)
	sysCopy := append([]string(nil), sysLogs...)
	mu.Unlock()

	// Expect: 1 OOM + 1 UNHEALTHY + 3 EXITED_ABNORMALLY + 1 CRASH_LOOP = 6 events
	if len(eventsCopy) != 6 {
		t.Fatalf("expected 6 ingested events, got %d: %+v", len(eventsCopy), eventsCopy)
	}

	for _, k := range keysCopy {
		if k != "secret-agent-key" {
			t.Errorf("expected X-Agent-Key=secret-agent-key, got %q", k)
		}
	}

	if eventsCopy[0].EventType != "CONTAINER_OOM_KILLED" || !eventsCopy[0].OOMKilled {
		t.Errorf("expected event 0 CONTAINER_OOM_KILLED, got %+v", eventsCopy[0])
	}
	if strings.Contains(eventsCopy[0].TailLogs, "secretPass") {
		t.Errorf("secret leaked in event TailLogs: %s", eventsCopy[0].TailLogs)
	}

	if eventsCopy[1].EventType != "CONTAINER_UNHEALTHY" || eventsCopy[1].ResourceType != "database" || !strings.Contains(eventsCopy[1].HealthLog, "pg_isready") {
		t.Errorf("expected event 1 CONTAINER_UNHEALTHY for database with health_log, got %+v", eventsCopy[1])
	}

	if eventsCopy[5].EventType != "CONTAINER_CRASH_LOOP" || eventsCopy[5].Severity != "FATAL" {
		t.Errorf("expected event 5 CONTAINER_CRASH_LOOP FATAL, got %+v", eventsCopy[5])
	}

	if len(sysCopy) != 6 {
		t.Errorf("expected 6 synthetic system log markers, got %d: %v", len(sysCopy), sysCopy)
	}
}

func TestEventsWatcher_GracefulNoopOnUnsupportedRuntime(t *testing.T) {
	w := NewEventsWatcher(EventsWatcherConfig{
		Runtime:         &minimalNoEventsRuntime{},
		ControlPlaneURL: "http://localhost:59999",
	})
	done := make(chan struct{})
	go func() {
		w.Start(context.Background())
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(1 * time.Second):
		t.Fatal("expected EventsWatcher.Start to return immediately for runtimes without ContainerEventsSubscriber")
	}
}
