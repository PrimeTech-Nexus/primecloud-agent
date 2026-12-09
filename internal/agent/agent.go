// Package agent provides core lifecycle, configuration, and orchestration for the PrimeCloud Agent daemon.
package agent

import (
	"archive/tar"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc"

	"github.com/primecloud/primecloud-agent/internal/applications"
	"github.com/primecloud/primecloud-agent/internal/backup"
	"github.com/primecloud/primecloud-agent/internal/caddy"
	"github.com/primecloud/primecloud-agent/internal/haproxy"
	"github.com/primecloud/primecloud-agent/internal/logs"
	"github.com/primecloud/primecloud-agent/internal/metrics"
	"github.com/primecloud/primecloud-agent/internal/mongodb"
	"github.com/primecloud/primecloud-agent/internal/mysql"
	"github.com/primecloud/primecloud-agent/internal/network"
	"github.com/primecloud/primecloud-agent/internal/operations"
	"github.com/primecloud/primecloud-agent/internal/postgres"
	pb "github.com/primecloud/primecloud-agent/internal/protocol"
	"github.com/primecloud/primecloud-agent/internal/recovery"
	"github.com/primecloud/primecloud-agent/internal/runtime"
	"github.com/primecloud/primecloud-agent/internal/terminal"
	"github.com/primecloud/primecloud-agent/internal/transport"
	"github.com/primecloud/primecloud-agent/internal/valkey"
	"github.com/primecloud/primecloud-agent/internal/vault"
)

// State represents the runtime state of the Agent daemon.
type State string

const (
	StateInitializing State = "INITIALIZING"
	StateRegistering  State = "REGISTERING"
	StateReady        State = "READY"
	StateDegraded     State = "DEGRADED"
	StateStopping     State = "STOPPING"
	StateStopped      State = "STOPPED"
)

// Agent represents the privileged PrimeCloud Agent daemon running on a compute node.
type Agent struct {
	cfg              *Config
	logger           *slog.Logger
	state            atomic.Value
	ctx              context.Context
	cancel           context.CancelFunc
	wg               sync.WaitGroup
	stopOnce         sync.Once
	startTime        time.Time
	metricsCollector *metrics.Collector
	logHarvester     *logs.Harvester
	eventsWatcher    *runtime.EventsWatcher
	dispatcher       *operations.Dispatcher
	valkeyConsumer   *transport.ValkeyConsumer
	runtime          runtime.ContainerRuntime
	shellServer      *transport.DatabaseShellServer
	shellGRPCServer  *grpc.Server
	shellListener    net.Listener
}

// NewAgent constructs a new Agent daemon instance.
func NewAgent(cfg *Config, logger *slog.Logger) (*Agent, error) {
	return NewAgentWithRuntime(cfg, nil, logger)
}

// NewAgentWithRuntime constructs a new Agent daemon instance with an optional custom ContainerRuntime.
func NewAgentWithRuntime(cfg *Config, customRT runtime.ContainerRuntime, logger *slog.Logger) (*Agent, error) {
	if cfg == nil {
		return nil, ErrInvalidConfig
	}
	if logger == nil {
		logger = slog.Default()
	}

	a := &Agent{
		cfg:       cfg,
		logger:    logger.With("component", "agent_daemon"),
		startTime: time.Now(),
	}
	a.state.Store(StateInitializing)

	// Initialize Container Runtime
	rt := customRT
	if rt == nil {
		dockerRT, err := runtime.NewDockerRuntime()
		if err != nil {
			a.logger.Warn("docker_runtime_init_warning", "error", err)
		} else {
			rt = dockerRT
		}
	}
	a.runtime = rt

	// Initialize Managed-Data Network Manager.
	// The Manager uses the Docker client to create and manage pc-net-<environmentID> bridge networks
	// that provide DNS-based isolation for PostgreSQL, Valkey and Application containers.
	var netMgr *network.Manager
	if dRT, ok := rt.(*runtime.DockerRuntime); ok && dRT != nil {
		netMgr = network.NewManager(dRT.Client(), cfg.NodeID, a.logger)
		a.logger.Info("managed_data_network_manager_initialized", "node_id", cfg.NodeID)
	}

	// Initialize Vault client if specified
	var vaultClient *vault.Client
	if cfg.VaultAddr != "" {
		vClient, err := vault.NewClient(vault.Config{
			Address:  cfg.VaultAddr,
			Token:    cfg.BootstrapToken,
			RoleID:   cfg.VaultRoleID,
			SecretID: cfg.VaultSecretID,
		})
		if err != nil {
			a.logger.Warn("vault_client_init_warning", "error", err)
		} else {
			vaultClient = vClient
			authMode := "none"
			if cfg.VaultRoleID != "" && cfg.VaultSecretID != "" {
				authMode = "approle"
			} else if cfg.BootstrapToken != "" {
				authMode = "token"
			}
			a.logger.Info("vault_client_configured",
				"address", cfg.VaultAddr,
				"auth_mode", authMode,
			)
		}
	}

	// Initialize Log Harvester early so Deployer, route configuration, and EventsWatcher can integrate with it
	a.logHarvester = logs.NewHarvesterWithAuth(
		rt,
		cfg.ControlPlaneHTTPURL,
		cfg.AgentKey,
		cfg.NodeID,
		logs.DefaultBatchSize,
		5*time.Second,
		a.logger,
	)

	// Build Operation Dispatcher with registered handlers
	deployer := applications.NewDeployer(rt, vaultClient, a.logger)
	deployer.SetLogHarvester(a.logHarvester)
	registry := operations.NewRegistry()

	// 1. deploy_application
	registry.Register("deploy_application", func(ctx context.Context, op *pb.OperationEnvelope) (*pb.OperationResponse, error) {
		payload := parsePayloadMap(op.PayloadJson)

		// 1. Resolve resource_id: use payload.resource_id when present, otherwise fall back to payload.application_id
		resourceID := op.ResourceId
		if resourceID == "" {
			if rID, ok := payload["resource_id"].(string); ok && rID != "" {
				resourceID = rID
			}
		}
		if resourceID == "" {
			if aID, ok := payload["application_id"].(string); ok && aID != "" {
				resourceID = aID
			}
		}

		// 2. Resolve application_id: use payload.application_id; do NOT replace it with operation_id when application_id exists
		appID := ""
		if aID, ok := payload["application_id"].(string); ok && aID != "" {
			appID = aID
		} else if resourceID != "" {
			appID = resourceID
		} else {
			appID = op.OperationId
		}

		if resourceID == "" {
			resourceID = appID
		}

		// 3. Resolve project_id: use payload.project_id; if missing, inspect parameters for project_id;
		// if still missing, fail clearly before Vault secret resolution rather than silently constructing an invalid tenant path
		projectID := op.ProjectId
		if projectID == "" {
			if pID, ok := payload["project_id"].(string); ok && pID != "" {
				projectID = pID
			}
		}
		if projectID == "" {
			if params, ok := payload["parameters"].(map[string]interface{}); ok {
				if pID, ok := params["project_id"].(string); ok && pID != "" {
					projectID = pID
				}
			}
		}

		// Fail clearly if secrets exist but project_id is missing
		hasSecrets := false
		if sRefs, ok := payload["secret_refs"].(map[string]interface{}); ok && len(sRefs) > 0 {
			hasSecrets = true
		}
		if envMap, ok := payload["env"].(map[string]interface{}); ok {
			for _, v := range envMap {
				if strV, ok := v.(string); ok && strings.HasPrefix(strV, "vault:") {
					hasSecrets = true
					break
				}
			}
		}
		if envVarsMap, ok := payload["env_vars"].(map[string]interface{}); ok {
			for _, v := range envVarsMap {
				if strV, ok := v.(string); ok && strings.HasPrefix(strV, "vault:") {
					hasSecrets = true
					break
				}
			}
		}

		if strings.TrimSpace(projectID) == "" && hasSecrets {
			errMsg := "DEPLOYMENT_FAILED: project_id is required for secret resolution but was not provided in deployment operation payload"
			return &pb.OperationResponse{
				OperationId:     op.OperationId,
				Status:          "FAILED",
				ErrorCode:       "MISSING_PROJECT_ID",
				Message:         errMsg,
				CompletedAtUnix: time.Now().Unix(),
			}, fmt.Errorf("%s", errMsg)
		}

		instanceID := op.OperationId

		containerID, err := deployer.Deploy(ctx, projectID, op.EnvironmentId, appID, instanceID, op.PayloadJson)
		if err != nil {
			errCode := "DEPLOYMENT_FAILED"
			errStr := err.Error()
			if strings.Contains(errStr, "IMAGE_PULL_FAILED") || strings.Contains(errStr, "failed to pull docker image") {
				errCode = "IMAGE_PULL_FAILED"
			} else if strings.Contains(errStr, "failed health check") || strings.Contains(errStr, "exited prematurely") || strings.Contains(errStr, "unhealthy status") {
				errCode = "APPLICATION_STARTUP_FAILED"
			}

			failMeta := map[string]interface{}{
				"stage":        "deploy",
				"container_id": containerID,
				"host_port":    0,
				"exit_code":    0,
				"oom_killed":   false,
				"http_status":  0,
				"probe_body":   "",
				"health_log":   "",
				"crash_logs":   "",
			}
			var rErr *applications.ReadinessError
			if errors.As(err, &rErr) && rErr != nil {
				if rErr.Stage != "" {
					failMeta["stage"] = rErr.Stage
				}
				if rErr.ContainerID != "" {
					failMeta["container_id"] = rErr.ContainerID
				}
				failMeta["host_port"] = rErr.HostPort
				failMeta["exit_code"] = rErr.ExitCode
				failMeta["oom_killed"] = rErr.OOMKilled
				failMeta["http_status"] = rErr.HTTPStatus
				failMeta["probe_body"] = rErr.ProbeBody
				failMeta["health_log"] = rErr.HealthLog
				failMeta["crash_logs"] = rErr.CrashLogs
			}
			failJSON, _ := json.Marshal(failMeta)

			if a.logHarvester != nil {
				a.logHarvester.EmitDeployLog(appID, instanceID, containerID, "failed", logs.SeverityError, fmt.Sprintf("Deployment failed (%s): %s", errCode, errStr), failMeta)
			}

			return &pb.OperationResponse{
				OperationId:     op.OperationId,
				Status:          "FAILED",
				ErrorCode:       errCode,
				ResultJson:      string(failJSON),
				Message:         err.Error(),
				CompletedAtUnix: time.Now().Unix(),
			}, err
		}

		// Determine application container workload port (defaults to 8000)
		containerPort := 8000
		if pVal, ok := payload["port"]; ok && pVal != nil {
			switch p := pVal.(type) {
			case float64:
				if p > 0 {
					containerPort = int(p)
				}
			case int:
				if p > 0 {
					containerPort = p
				}
			case string:
				if n, err := strconv.Atoi(strings.Split(strings.TrimSpace(p), "/")[0]); err == nil && n > 0 {
					containerPort = n
				}
			}
		}

		// Requirement 6: Read actual dynamically allocated HostPort from ContainerInspect
		var hostPort int
		inspect, inspectErr := rt.InspectContainer(ctx, containerID)
		if inspectErr == nil && inspect != nil && len(inspect.Ports) > 0 {
			targetKeys := []string{
				fmt.Sprintf("%d/tcp", containerPort),
				strconv.Itoa(containerPort),
				"8000/tcp",
				"8000",
			}
			for _, key := range targetKeys {
				if hpStr, ok := inspect.Ports[key]; ok && hpStr != "" {
					if hp, err := strconv.Atoi(hpStr); err == nil && hp > 0 {
						hostPort = hp
						break
					}
				}
			}
			if hostPort == 0 {
				for _, hpStr := range inspect.Ports {
					if hp, err := strconv.Atoi(hpStr); err == nil && hp > 0 {
						hostPort = hp
						break
					}
				}
			}
		}

		// Requirement 4, 5, 8:
		// Do not use ApplicationConfig.port as HostPort.
		// Do not fall back to payload["port"] as host_port.
		// When hostPort == 0, first inspect whether the container exited immediately so we report
		// APPLICATION_STARTUP_FAILED with actual stderr diagnostics instead of DYNAMIC_PORT_ALLOCATION_FAILED.
		// Always flush startup crash logs BEFORE removing the failed container.
		if hostPort == 0 {
			rawLogs := applications.ExtractContainerCrashLogs(ctx, rt, containerID)
			if a.logHarvester != nil {
				_ = a.logHarvester.FlushContainerNow(ctx, containerID, appID, instanceID, logs.ResourceTypeApplication)
			}

			if inspect != nil && (!inspect.Running || inspect.State == "exited" || inspect.State == "dead" || inspect.OOMKilled) {
				tailLogs := tailLastLines(rawLogs, 20)
				exitDetail := applications.FormatExitReason(inspect, rawLogs)
				errMsg := fmt.Sprintf("container exited prematurely with %s (state: %s)", exitDetail, inspect.State)
				if tailLogs != "" {
					errMsg = fmt.Sprintf("%s:\n%s", errMsg, tailLogs)
				}
				healthLog := ""
				if inspect.LastHealthLog != nil {
					healthLog = inspect.LastHealthLog.Output
				}
				failMeta := map[string]interface{}{
					"stage":        "port_binding",
					"container_id": containerID,
					"host_port":    hostPort,
					"exit_code":    inspect.ExitCode,
					"oom_killed":   inspect.OOMKilled,
					"http_status":  0,
					"probe_body":   "",
					"health_log":   healthLog,
					"crash_logs":   tailLogs,
				}
				failJSON, _ := json.Marshal(failMeta)
				if a.logHarvester != nil {
					a.logHarvester.EmitDeployLog(appID, instanceID, containerID, "failed", logs.SeverityError, errMsg, failMeta)
				}
				_ = rt.RemoveContainer(ctx, containerID, true)
				return &pb.OperationResponse{
					OperationId:     op.OperationId,
					Status:          "FAILED",
					ErrorCode:       "APPLICATION_STARTUP_FAILED",
					ResultJson:      string(failJSON),
					Message:         errMsg,
					CompletedAtUnix: time.Now().Unix(),
				}, fmt.Errorf("%s", errMsg)
			}

			errMsg := fmt.Sprintf("DEPLOYMENT_FAILED: Docker runtime did not allocate a valid dynamic host port for container %s (resolved host_port: %d, container_port: %d)", containerID, hostPort, containerPort)
			failMeta := map[string]interface{}{
				"stage":        "port_binding",
				"container_id": containerID,
				"host_port":    hostPort,
				"exit_code":    0,
				"oom_killed":   false,
				"http_status":  0,
				"probe_body":   "",
				"health_log":   "",
				"crash_logs":   tailLastLines(rawLogs, 20),
			}
			failJSON, _ := json.Marshal(failMeta)
			if a.logHarvester != nil {
				a.logHarvester.EmitDeployLog(appID, instanceID, containerID, "port_binding", logs.SeverityError, errMsg, failMeta)
			}
			_ = rt.RemoveContainer(ctx, containerID, true)
			return &pb.OperationResponse{
				OperationId:     op.OperationId,
				Status:          "FAILED",
				ErrorCode:       "DYNAMIC_PORT_ALLOCATION_FAILED",
				ResultJson:      string(failJSON),
				Message:         errMsg,
				CompletedAtUnix: time.Now().Unix(),
			}, fmt.Errorf("%s", errMsg)
		}

		if a.logHarvester != nil {
			a.logHarvester.EmitDeployLog(appID, instanceID, containerID, "port_binding", logs.SeverityInfo, fmt.Sprintf("Bound dynamic host port 127.0.0.1:%d -> %d/tcp", hostPort, containerPort), map[string]interface{}{
				"host_port":      hostPort,
				"container_port": containerPort,
			})
			a.logHarvester.EmitDeployLog(appID, instanceID, containerID, "completed", logs.SeverityInfo, fmt.Sprintf("Application container %s deployed and running on port %d", containerID, hostPort), map[string]interface{}{
				"host_port":      hostPort,
				"container_port": containerPort,
			})
		}

		resMap := map[string]interface{}{
			"container_id":   containerID,
			"status":         "RUNNING",
			"node_id":        cfg.NodeID,
			"container_port": containerPort,
			"port":           containerPort,
			"host_port":      hostPort,
		}
		resBytes, _ := json.Marshal(resMap)

		return &pb.OperationResponse{
			OperationId:     op.OperationId,
			Status:          "SUCCEEDED",
			ResultJson:      string(resBytes),
			Message:         fmt.Sprintf("Application container %s started successfully", containerID),
			CompletedAtUnix: time.Now().Unix(),
			ProgressPercent: 100,
		}, nil
	}, nil)

	// stop_application & workload.stop (suspension with data preservation)
	stopAppHandler := func(ctx context.Context, op *pb.OperationEnvelope) (*pb.OperationResponse, error) {
		containerID := resolveAppContainerTarget(ctx, rt, op)
		if containerID == "" {
			return &pb.OperationResponse{
				OperationId:     op.OperationId,
				Status:          "SUCCEEDED",
				Message:         "No matching application container found on this node to stop",
				CompletedAtUnix: time.Now().Unix(),
			}, nil
		}
		if err := applications.StopApplication(ctx, rt, containerID, 10); err != nil {
			return &pb.OperationResponse{
				OperationId:     op.OperationId,
				Status:          "FAILED",
				ErrorCode:       "STOP_FAILED",
				Message:         err.Error(),
				CompletedAtUnix: time.Now().Unix(),
			}, err
		}
		return &pb.OperationResponse{
			OperationId:     op.OperationId,
			Status:          "SUCCEEDED",
			Message:         fmt.Sprintf("Application container %s stopped successfully (volumes and data preserved)", containerID),
			CompletedAtUnix: time.Now().Unix(),
		}, nil
	}
	registry.Register("stop_application", stopAppHandler, nil)
	registry.Register("workload.stop", stopAppHandler, nil)
	registry.Register("suspend_application", stopAppHandler, nil)

	// start_application & workload.start (reactivation)
	startAppHandler := func(ctx context.Context, op *pb.OperationEnvelope) (*pb.OperationResponse, error) {
		containerID := resolveAppContainerTarget(ctx, rt, op)
		if containerID == "" {
			return &pb.OperationResponse{
				OperationId:     op.OperationId,
				Status:          "SUCCEEDED",
				Message:         "No matching application container found on this node to start",
				CompletedAtUnix: time.Now().Unix(),
			}, nil
		}
		if err := applications.StartApplication(ctx, rt, containerID); err != nil {
			return &pb.OperationResponse{
				OperationId:     op.OperationId,
				Status:          "FAILED",
				ErrorCode:       "START_FAILED",
				Message:         err.Error(),
				CompletedAtUnix: time.Now().Unix(),
			}, err
		}
		return &pb.OperationResponse{
			OperationId:     op.OperationId,
			Status:          "SUCCEEDED",
			Message:         fmt.Sprintf("Application container %s started successfully", containerID),
			CompletedAtUnix: time.Now().Unix(),
		}, nil
	}
	registry.Register("start_application", startAppHandler, nil)
	registry.Register("workload.start", startAppHandler, nil)
	registry.Register("resume_application", startAppHandler, nil)

	// 2. restart_application
	registry.Register("restart_application", func(ctx context.Context, op *pb.OperationEnvelope) (*pb.OperationResponse, error) {
		containerID := resolveAppContainerTarget(ctx, rt, op)
		if err := applications.RestartApplication(ctx, rt, containerID, 10); err != nil {
			return &pb.OperationResponse{
				OperationId:     op.OperationId,
				Status:          "FAILED",
				ErrorCode:       "RESTART_FAILED",
				Message:         err.Error(),
				CompletedAtUnix: time.Now().Unix(),
			}, err
		}
		return &pb.OperationResponse{
			OperationId:     op.OperationId,
			Status:          "SUCCEEDED",
			Message:         fmt.Sprintf("Application container %s restarted successfully", containerID),
			CompletedAtUnix: time.Now().Unix(),
		}, nil
	}, nil)

	// 3. remove_application
	registry.Register("remove_application", func(ctx context.Context, op *pb.OperationEnvelope) (*pb.OperationResponse, error) {
		containerID := resolveAppContainerTarget(ctx, rt, op)
		if err := applications.RemoveApplication(ctx, rt, containerID, true); err != nil {
			return &pb.OperationResponse{
				OperationId:     op.OperationId,
				Status:          "FAILED",
				ErrorCode:       "REMOVE_FAILED",
				Message:         err.Error(),
				CompletedAtUnix: time.Now().Unix(),
			}, err
		}
		return &pb.OperationResponse{
			OperationId:     op.OperationId,
			Status:          "SUCCEEDED",
			Message:         fmt.Sprintf("Application container %s removed successfully", containerID),
			CompletedAtUnix: time.Now().Unix(),
		}, nil
	}, nil)

	// 4. health_check_application (active HTTP probe enabled)
	registry.Register("health_check_application", func(ctx context.Context, op *pb.OperationEnvelope) (*pb.OperationResponse, error) {
		containerID := resolveAppContainerTarget(ctx, rt, op)
		payload := parsePayloadMap(op.PayloadJson)
		containerPort := 8000
		if p, ok := payload["port"].(float64); ok && p > 0 {
			containerPort = int(p)
		}
		path := "/health"
		if p, ok := payload["path"].(string); ok && p != "" {
			path = p
		}
		if !strings.HasPrefix(path, "/") {
			path = "/" + path
		}
		timeoutSec := 10
		if t, ok := payload["timeout_seconds"].(float64); ok && t > 0 {
			timeoutSec = int(t)
		}

		if err := applications.WaitForContainerReady(ctx, rt, containerID, time.Duration(timeoutSec)*time.Second); err != nil {
			failMeta := map[string]interface{}{
				"stage":        "readiness",
				"container_id": containerID,
				"host_port":    0,
				"exit_code":    0,
				"oom_killed":   false,
				"http_status":  0,
				"probe_body":   "",
				"health_log":   "",
				"crash_logs":   "",
			}
			var rErr *applications.ReadinessError
			if errors.As(err, &rErr) && rErr != nil {
				failMeta["host_port"] = rErr.HostPort
				failMeta["exit_code"] = rErr.ExitCode
				failMeta["oom_killed"] = rErr.OOMKilled
				failMeta["health_log"] = rErr.HealthLog
				failMeta["crash_logs"] = rErr.CrashLogs
			}
			failJSON, _ := json.Marshal(failMeta)
			return &pb.OperationResponse{
				OperationId:     op.OperationId,
				Status:          "FAILED",
				ErrorCode:       "HEALTH_CHECK_FAILED",
				ResultJson:      string(failJSON),
				Message:         err.Error(),
				CompletedAtUnix: time.Now().Unix(),
			}, err
		}

		inspect, err := rt.InspectContainer(ctx, containerID)
		if err != nil || inspect == nil || !inspect.Running {
			exitCode := 0
			oomKilled := false
			if inspect != nil {
				exitCode = inspect.ExitCode
				oomKilled = inspect.OOMKilled
			}
			crashLogs := applications.ExtractContainerCrashLogs(ctx, rt, containerID)
			failMeta := map[string]interface{}{
				"stage":        "health_check",
				"container_id": containerID,
				"host_port":    0,
				"exit_code":    exitCode,
				"oom_killed":   oomKilled,
				"http_status":  0,
				"probe_body":   "",
				"health_log":   "",
				"crash_logs":   crashLogs,
			}
			failJSON, _ := json.Marshal(failMeta)
			return &pb.OperationResponse{
				OperationId:     op.OperationId,
				Status:          "FAILED",
				ErrorCode:       "CONTAINER_NOT_RUNNING",
				ResultJson:      string(failJSON),
				Message:         fmt.Sprintf("container %s is not running", containerID),
				CompletedAtUnix: time.Now().Unix(),
			}, fmt.Errorf("container not running")
		}

		hostPort := 0
		if len(inspect.Ports) > 0 {
			targetKeys := []string{
				fmt.Sprintf("%d/tcp", containerPort),
				strconv.Itoa(containerPort),
				"8000/tcp",
				"8000",
			}
			for _, key := range targetKeys {
				if hpStr, ok := inspect.Ports[key]; ok && hpStr != "" {
					if hp, err := strconv.Atoi(hpStr); err == nil && hp > 0 {
						hostPort = hp
						break
					}
				}
			}
			if hostPort == 0 {
				for _, hpStr := range inspect.Ports {
					if hp, err := strconv.Atoi(hpStr); err == nil && hp > 0 {
						hostPort = hp
						break
					}
				}
			}
		}

		var probeRes *applications.HTTPProbeResult
		if hostPort > 0 {
			probeURL := fmt.Sprintf("http://127.0.0.1:%d%s", hostPort, path)
			abortCheck := func() error {
				cur, inspErr := rt.InspectContainer(ctx, containerID)
				if inspErr == nil && cur != nil && !cur.Running {
					return fmt.Errorf("container exited during HTTP health probe (%s)", applications.FormatExitReason(cur, ""))
				}
				return nil
			}
			probeRes = applications.ProbeHTTPWithRetry(
				ctx,
				probeURL,
				0,
				time.Duration(timeoutSec)*time.Second,
				500*time.Millisecond,
				abortCheck,
			)
			if probeRes == nil || !probeRes.OK {
				crashLogs := applications.ExtractContainerCrashLogs(ctx, rt, containerID)
				curInspect, _ := rt.InspectContainer(ctx, containerID)
				exitCode := 0
				oomKilled := false
				healthLog := ""
				if curInspect != nil {
					exitCode = curInspect.ExitCode
					oomKilled = curInspect.OOMKilled
					if curInspect.LastHealthLog != nil {
						healthLog = curInspect.LastHealthLog.Output
					}
				}

				httpStatus := 0
				probeBody := ""
				latencyMs := int64(0)
				probeErr := "unknown probe error"
				attempts := 0
				if probeRes != nil {
					httpStatus = probeRes.StatusCode
					probeBody = probeRes.Body
					latencyMs = probeRes.LatencyMs
					attempts = probeRes.Attempts
					if probeRes.Error != "" {
						probeErr = probeRes.Error
					}
				}

				var errMsg string
				if httpStatus > 0 {
					errMsg = fmt.Sprintf("HTTP health check failed on path %s (status %d, latency %dms, attempts=%d): %s", path, httpStatus, latencyMs, attempts, probeErr)
					if probeBody != "" {
						errMsg = fmt.Sprintf("%s\n--- Response Body ---\n%s", errMsg, probeBody)
					}
				} else {
					errMsg = fmt.Sprintf("HTTP health check failed on path %s (latency %dms, attempts=%d): %s", path, latencyMs, attempts, probeErr)
				}
				if crashLogs != "" {
					errMsg = fmt.Sprintf("%s\n--- Application Output ---\n%s", errMsg, crashLogs)
				}

				failMeta := map[string]interface{}{
					"stage":        "health_check",
					"container_id": containerID,
					"host_port":    hostPort,
					"path":         path,
					"http_status":  httpStatus,
					"probe_body":   probeBody,
					"latency_ms":   latencyMs,
					"attempts":     attempts,
					"probe_error":  probeErr,
					"exit_code":    exitCode,
					"oom_killed":   oomKilled,
					"health_log":   healthLog,
					"crash_logs":   crashLogs,
				}
				failJSON, _ := json.Marshal(failMeta)

				return &pb.OperationResponse{
					OperationId:     op.OperationId,
					Status:          "FAILED",
					ErrorCode:       "APPLICATION_STARTUP_FAILED",
					ResultJson:      string(failJSON),
					Message:         errMsg,
					CompletedAtUnix: time.Now().Unix(),
				}, fmt.Errorf("%s", errMsg)
			}
		}

		okMeta := map[string]interface{}{
			"container_id": containerID,
			"host_port":    hostPort,
			"path":         path,
			"status":       "HEALTHY",
		}
		if probeRes != nil {
			okMeta["http_status"] = probeRes.StatusCode
			okMeta["latency_ms"] = probeRes.LatencyMs
			okMeta["attempts"] = probeRes.Attempts
			if probeRes.Body != "" {
				okMeta["probe_body"] = probeRes.Body
			}
		}
		okJSON, _ := json.Marshal(okMeta)

		return &pb.OperationResponse{
			OperationId:     op.OperationId,
			Status:          "SUCCEEDED",
			ResultJson:      string(okJSON),
			Message:         fmt.Sprintf("Application container %s is healthy", containerID),
			CompletedAtUnix: time.Now().Unix(),
		}, nil
	}, nil)

	// Managed Services & Ingress Drivers
	caddySitesDir := os.Getenv("PRIMECLOUD_CADDY_CONFIG_DIR")
	if caddySitesDir == "" {
		caddySitesDir = "/etc/caddy/sites-enabled"
	}
	caddyMgr := caddy.NewManager(caddySitesDir, "http://127.0.0.1:2019", a.logger)

	haproxyConfDir := os.Getenv("PRIMECLOUD_HAPROXY_CONFIG_DIR")
	if haproxyConfDir == "" {
		haproxyConfDir = "/etc/haproxy/conf.d"
	}
	haproxyMgr := haproxy.NewManager(haproxyConfDir, a.logger)
	pgProv := postgres.NewProvisioner(rt, vaultClient, cfg.ResourceDir, a.logger)
	pgLC := postgres.NewLifecycleManager(rt)
	pgRotator := postgres.NewRotator(rt, vaultClient, a.logger)
	vkProv := valkey.NewProvisioner(rt, vaultClient, cfg.ResourceDir, a.logger)
	vkLC := valkey.NewLifecycleManager(rt)
	myProv := mysql.NewProvisioner(rt, vaultClient, cfg.ResourceDir, a.logger)
	myLC := mysql.NewLifecycleManager(rt)
	mgProv := mongodb.NewProvisioner(rt, vaultClient, cfg.ResourceDir, a.logger)
	mgLC := mongodb.NewLifecycleManager(rt)

	// Wire the managed-data network manager into all provisioners and the deployer.
	// When netMgr is non-nil, each provisioner and the deployer will attach containers
	// to the appropriate pc-net-<environmentID> bridge network after startup.
	if netMgr != nil {
		pgProv.SetNetworkManager(netMgr)
		vkProv.SetNetworkManager(netMgr)
		myProv.SetNetworkManager(netMgr)
		mgProv.SetNetworkManager(netMgr)
		deployer.SetNetworkManager(netMgr)
	}

	// 5. configure_route
	registry.Register("configure_route", func(ctx context.Context, op *pb.OperationEnvelope) (*pb.OperationResponse, error) {
		payload := parsePayloadMap(op.PayloadJson)
		domain, _ := payload["domain"].(string)
		if domain == "" {
			domain = op.ResourceId
		}
		if domain == "" {
			return &pb.OperationResponse{
				OperationId:     op.OperationId,
				Status:          "FAILED",
				ErrorCode:       "INVALID_DOMAIN",
				Message:         "domain is required for route configuration",
				CompletedAtUnix: time.Now().Unix(),
			}, fmt.Errorf("domain is required")
		}

		targetHost := "127.0.0.1"
		if th, ok := payload["target_host"].(string); ok && th != "" {
			targetHost = th
		}

		var targetPort int
		if tp, ok := payload["target_port"].(float64); ok {
			targetPort = int(tp)
		} else if tp, ok := payload["target_port"].(int); ok {
			targetPort = tp
		} else if tpStr, ok := payload["target_port"].(string); ok {
			targetPort, _ = strconv.Atoi(tpStr)
		}

		upstream, _ := payload["upstream"].(string)
		if upstream == "" && targetPort > 0 {
			upstream = fmt.Sprintf("%s:%d", targetHost, targetPort)
		}

		if upstream == "" {
			return &pb.OperationResponse{
				OperationId:     op.OperationId,
				Status:          "FAILED",
				ErrorCode:       "INVALID_UPSTREAM",
				Message:         "upstream or valid target_port is required for route configuration",
				CompletedAtUnix: time.Now().Unix(),
			}, fmt.Errorf("upstream or target_port required")
		}

		tlsEnabled := true
		if te, ok := payload["tls_enabled"].(bool); ok {
			tlsEnabled = te
		} else if te, ok := payload["tls"].(bool); ok {
			tlsEnabled = te
		}

		tlsMode := ""
		if tm, ok := payload["tls_mode"].(string); ok {
			tlsMode = strings.ToLower(strings.TrimSpace(tm))
		}

		customDomain := false
		if cd, ok := payload["custom_domain"].(bool); ok {
			customDomain = cd
		} else if cd, ok := payload["is_custom_domain"].(bool); ok {
			customDomain = cd
		}

		routeCfg := &caddy.RouteConfig{
			Domain:       domain,
			Upstream:     upstream,
			TLS:          tlsEnabled,
			TLSMode:      tlsMode,
			CustomDomain: customDomain,
		}

		if err := caddyMgr.ConfigureRoute(ctx, routeCfg); err != nil {
			return &pb.OperationResponse{
				OperationId:     op.OperationId,
				Status:          "FAILED",
				ErrorCode:       "CONFIGURE_ROUTE_FAILED",
				Message:         fmt.Sprintf("failed to configure route for domain %s: %v", domain, err),
				CompletedAtUnix: time.Now().Unix(),
			}, err
		}

		// Update dynamic Caddy access log domainMap so custom domains attribute HTTP logs to canonical App UUID
		appResID := ""
		if aID, ok := payload["application_id"].(string); ok && strings.TrimSpace(aID) != "" {
			appResID = strings.TrimSpace(aID)
		} else if rID, ok := payload["resource_id"].(string); ok && strings.TrimSpace(rID) != "" {
			appResID = strings.TrimSpace(rID)
		} else if strings.TrimSpace(op.ResourceId) != "" && !strings.EqualFold(strings.TrimSpace(op.ResourceId), strings.TrimSpace(domain)) {
			appResID = strings.TrimSpace(op.ResourceId)
		}
		if appResID != "" && a.logHarvester != nil {
			a.logHarvester.UpdateDomainMapping(domain, appResID)
		}

		urlScheme := "https"
		if !tlsEnabled || tlsMode == "none" || tlsMode == "off" || tlsMode == "http" {
			urlScheme = "http"
		}

		resData := map[string]interface{}{
			"route_id": fmt.Sprintf("route-%s", op.OperationId),
			"domain":   domain,
			"upstream": upstream,
			"status":   "ACTIVE",
			"url":      fmt.Sprintf("%s://%s", urlScheme, domain),
		}
		if tlsMode != "" {
			resData["tls_mode"] = tlsMode
		}
		resJSONBytes, _ := json.Marshal(resData)

		return &pb.OperationResponse{
			OperationId:     op.OperationId,
			Status:          "SUCCEEDED",
			ResultJson:      string(resJSONBytes),
			Message:         fmt.Sprintf("Route for %s configured successfully pointing to %s", domain, upstream),
			CompletedAtUnix: time.Now().Unix(),
			ProgressPercent: 100,
		}, nil
	}, nil)

	// 6. remove_route
	registry.Register("remove_route", func(ctx context.Context, op *pb.OperationEnvelope) (*pb.OperationResponse, error) {
		payload := parsePayloadMap(op.PayloadJson)
		domain, _ := payload["domain"].(string)
		if domain == "" {
			domain = op.ResourceId
		}
		if domain == "" {
			return &pb.OperationResponse{
				OperationId:     op.OperationId,
				Status:          "FAILED",
				ErrorCode:       "INVALID_DOMAIN",
				Message:         "domain is required for route removal",
				CompletedAtUnix: time.Now().Unix(),
			}, fmt.Errorf("domain is required")
		}

		if err := caddyMgr.RemoveRoute(ctx, domain); err != nil {
			return &pb.OperationResponse{
				OperationId:     op.OperationId,
				Status:          "FAILED",
				ErrorCode:       "REMOVE_ROUTE_FAILED",
				Message:         fmt.Sprintf("failed to remove route for domain %s: %v", domain, err),
				CompletedAtUnix: time.Now().Unix(),
			}, err
		}
		if a.logHarvester != nil {
			a.logHarvester.RemoveDomainMapping(domain)
		}

		resData := map[string]interface{}{
			"status": "ROUTE_REMOVED",
			"domain": domain,
		}
		resJSONBytes, _ := json.Marshal(resData)

		return &pb.OperationResponse{
			OperationId:     op.OperationId,
			Status:          "SUCCEEDED",
			ResultJson:      string(resJSONBytes),
			Message:         fmt.Sprintf("Route for %s removed successfully", domain),
			CompletedAtUnix: time.Now().Unix(),
			ProgressPercent: 100,
		}, nil
	}, nil)

	// 5. provision_postgres
	registry.Register("provision_postgres", func(ctx context.Context, op *pb.OperationEnvelope) (*pb.OperationResponse, error) {
		resID := extractResourceID(op, "postgres_id")
		payload := parsePayloadMap(op.PayloadJson)

		// Validate external access settings upfront
		extAccessEnabled := isExternalAccessEnabled(payload)
		var extPort int
		if extAccessEnabled {
			extPort = extractExternalPort(payload)
			if extPort <= 0 || extPort > 65535 {
				return &pb.OperationResponse{
					OperationId:     op.OperationId,
					Status:          "FAILED",
					ErrorCode:       "HAPROXY_CONFIG_FAILED",
					Message:         fmt.Sprintf("failed to generate haproxy snippet: invalid external port %d (must be between 1 and 65535)", extPort),
					CompletedAtUnix: time.Now().Unix(),
				}, fmt.Errorf("failed to generate haproxy snippet: invalid external port %d (must be between 1 and 65535)", extPort)
			}
		}

		image := "postgres:16-alpine"
		if img, ok := payload["image"].(string); ok && img != "" {
			image = img
		} else if ver, ok := payload["version"].(string); ok && ver != "" {
			image = fmt.Sprintf("postgres:%s-alpine", ver)
		}

		hostPort := ""
		if hp, ok := payload["host_port"].(string); ok {
			hostPort = hp
		}

		projectID := op.ProjectId
		if projectID == "" {
			if pid, ok := payload["project_id"].(string); ok && pid != "" {
				projectID = pid
			}
		}
		if projectID == "" {
			if accID, ok := payload["account_id"].(string); ok && accID != "" {
				projectID = accID
			}
		}
		if projectID == "" {
			projectID = "default"
		}

		// Extract environment_id for managed-data network attachment.
		// The control plane embeds it in the operation payload.
		environmentID := op.EnvironmentId
		if environmentID == "" {
			if eid, ok := payload["environment_id"].(string); ok && eid != "" {
				environmentID = eid
			}
		}

		cpuLim, _ := payload["cpu_limit"].(string)
		memLim, _ := payload["memory_limit"].(string)
		var customLimits *runtime.ResourceLimits
		if cpuLim != "" || memLim != "" {
			customLimits = applications.ParseResourceLimits(nil, cpuLim, memLim)
		}

		provRes, err := pgProv.ProvisionWithProjectAndLimits(ctx, projectID, environmentID, resID, image, hostPort, customLimits)
		if err != nil {
			return &pb.OperationResponse{
				OperationId:     op.OperationId,
				Status:          "FAILED",
				ErrorCode:       "PROVISION_POSTGRES_FAILED",
				Message:         err.Error(),
				CompletedAtUnix: time.Now().Unix(),
			}, err
		}

		resData := map[string]interface{}{
			"resource_id":      provRes.ResourceID,
			"container_id":     provRes.ContainerID,
			"endpoint":         provRes.Endpoint,
			"vault_secret_ref": provRes.VaultSecretRef,
			"volume_path":      provRes.VolumePath,
			"status":           "AVAILABLE",
			"node_id":          cfg.NodeID,
		}

		if extAccessEnabled {
			resData["external_port"] = extPort
			resData["external_access"] = true
		}

		resBytes, _ := json.Marshal(resData)

		return &pb.OperationResponse{
			OperationId:     op.OperationId,
			Status:          "SUCCEEDED",
			ResultJson:      string(resBytes),
			Message:         fmt.Sprintf("PostgreSQL container %s provisioned and available", provRes.ContainerID),
			CompletedAtUnix: time.Now().Unix(),
			ProgressPercent: 100,
		}, nil
	}, nil)

	// 6. start_postgres
	registry.Register("start_postgres", func(ctx context.Context, op *pb.OperationEnvelope) (*pb.OperationResponse, error) {
		resID := extractResourceID(op, "postgres_id")
		containerName := resID
		if !strings.HasPrefix(containerName, "pc-pg-") {
			containerName = fmt.Sprintf("pc-pg-%s", resID)
		}
		if err := pgLC.Start(ctx, containerName); err != nil {
			return &pb.OperationResponse{
				OperationId:     op.OperationId,
				Status:          "FAILED",
				ErrorCode:       "START_POSTGRES_FAILED",
				Message:         err.Error(),
				CompletedAtUnix: time.Now().Unix(),
			}, err
		}
		resJSON := fmt.Sprintf(`{"container_id":%q,"status":"AVAILABLE","node_id":%q}`, containerName, cfg.NodeID)
		return &pb.OperationResponse{
			OperationId:     op.OperationId,
			Status:          "SUCCEEDED",
			ResultJson:      resJSON,
			Message:         fmt.Sprintf("PostgreSQL container %s started successfully", containerName),
			CompletedAtUnix: time.Now().Unix(),
		}, nil
	}, nil)

	// 7. stop_postgres
	registry.Register("stop_postgres", func(ctx context.Context, op *pb.OperationEnvelope) (*pb.OperationResponse, error) {
		resID := extractResourceID(op, "postgres_id")
		containerName := resID
		if !strings.HasPrefix(containerName, "pc-pg-") {
			containerName = fmt.Sprintf("pc-pg-%s", resID)
		}
		if err := pgLC.Stop(ctx, containerName, 10); err != nil {
			return &pb.OperationResponse{
				OperationId:     op.OperationId,
				Status:          "FAILED",
				ErrorCode:       "STOP_POSTGRES_FAILED",
				Message:         err.Error(),
				CompletedAtUnix: time.Now().Unix(),
			}, err
		}
		resJSON := fmt.Sprintf(`{"container_id":%q,"status":"STOPPED","node_id":%q}`, containerName, cfg.NodeID)
		return &pb.OperationResponse{
			OperationId:     op.OperationId,
			Status:          "SUCCEEDED",
			ResultJson:      resJSON,
			Message:         fmt.Sprintf("PostgreSQL container %s stopped successfully", containerName),
			CompletedAtUnix: time.Now().Unix(),
		}, nil
	}, nil)

	// 8. restart_postgres
	registry.Register("restart_postgres", func(ctx context.Context, op *pb.OperationEnvelope) (*pb.OperationResponse, error) {
		resID := extractResourceID(op, "postgres_id")
		containerName := resID
		if !strings.HasPrefix(containerName, "pc-pg-") {
			containerName = fmt.Sprintf("pc-pg-%s", resID)
		}
		if err := pgLC.Restart(ctx, containerName, 10); err != nil {
			return &pb.OperationResponse{
				OperationId:     op.OperationId,
				Status:          "FAILED",
				ErrorCode:       "RESTART_POSTGRES_FAILED",
				Message:         err.Error(),
				CompletedAtUnix: time.Now().Unix(),
			}, err
		}
		resJSON := fmt.Sprintf(`{"container_id":%q,"status":"AVAILABLE","node_id":%q}`, containerName, cfg.NodeID)
		return &pb.OperationResponse{
			OperationId:     op.OperationId,
			Status:          "SUCCEEDED",
			ResultJson:      resJSON,
			Message:         fmt.Sprintf("PostgreSQL container %s restarted successfully", containerName),
			CompletedAtUnix: time.Now().Unix(),
		}, nil
	}, nil)

	// 9. deprovision_postgres
	registry.Register("deprovision_postgres", func(ctx context.Context, op *pb.OperationEnvelope) (*pb.OperationResponse, error) {
		resID := extractResourceID(op, "postgres_id")
		containerName := resID
		if !strings.HasPrefix(containerName, "pc-pg-") {
			containerName = fmt.Sprintf("pc-pg-%s", resID)
		}
		if err := pgLC.Remove(ctx, containerName); err != nil {
			return &pb.OperationResponse{
				OperationId:     op.OperationId,
				Status:          "FAILED",
				ErrorCode:       "DEPROVISION_POSTGRES_FAILED",
				Message:         err.Error(),
				CompletedAtUnix: time.Now().Unix(),
			}, err
		}
		volDir := filepath.Join(cfg.ResourceDir, "postgres", resID)
		_ = os.RemoveAll(volDir)

		resJSON := fmt.Sprintf(`{"container_id":%q,"status":"DELETED","node_id":%q}`, containerName, cfg.NodeID)
		return &pb.OperationResponse{
			OperationId:     op.OperationId,
			Status:          "SUCCEEDED",
			ResultJson:      resJSON,
			Message:         fmt.Sprintf("PostgreSQL container %s and resources deprovisioned successfully", containerName),
			CompletedAtUnix: time.Now().Unix(),
		}, nil
	}, nil)

	// 10. health_check_postgres
	registry.Register("health_check_postgres", func(ctx context.Context, op *pb.OperationEnvelope) (*pb.OperationResponse, error) {
		resID := extractResourceID(op, "postgres_id")
		containerName := resID
		if !strings.HasPrefix(containerName, "pc-pg-") {
			containerName = fmt.Sprintf("pc-pg-%s", resID)
		}
		if rt == nil {
			return &pb.OperationResponse{
				OperationId:     op.OperationId,
				Status:          "FAILED",
				ErrorCode:       "RUNTIME_UNAVAILABLE",
				Message:         "container runtime is not available",
				CompletedAtUnix: time.Now().Unix(),
			}, fmt.Errorf("runtime unavailable")
		}
		inspect, err := rt.InspectContainer(ctx, containerName)
		if err != nil {
			return &pb.OperationResponse{
				OperationId:     op.OperationId,
				Status:          "FAILED",
				ErrorCode:       "HEALTH_CHECK_FAILED",
				Message:         fmt.Sprintf("failed to inspect container: %v", err),
				CompletedAtUnix: time.Now().Unix(),
			}, err
		}
		if !inspect.Running {
			return &pb.OperationResponse{
				OperationId:     op.OperationId,
				Status:          "FAILED",
				ErrorCode:       "CONTAINER_NOT_RUNNING",
				Message:         fmt.Sprintf("container %s is not running (state=%s)", containerName, inspect.State),
				CompletedAtUnix: time.Now().Unix(),
			}, fmt.Errorf("container %s is not running", containerName)
		}
		if inspect.Health == "unhealthy" {
			return &pb.OperationResponse{
				OperationId:     op.OperationId,
				Status:          "FAILED",
				ErrorCode:       "CONTAINER_UNHEALTHY",
				Message:         fmt.Sprintf("container %s health status is unhealthy", containerName),
				CompletedAtUnix: time.Now().Unix(),
			}, fmt.Errorf("container %s is unhealthy", containerName)
		}
		return &pb.OperationResponse{
			OperationId:     op.OperationId,
			Status:          "SUCCEEDED",
			Message:         fmt.Sprintf("PostgreSQL container %s is healthy", containerName),
			CompletedAtUnix: time.Now().Unix(),
		}, nil
	}, nil)

	// 10b. rotate_postgres
	registry.Register("rotate_postgres", func(ctx context.Context, op *pb.OperationEnvelope) (*pb.OperationResponse, error) {
		resID := extractResourceID(op, "postgres_id")
		payload := parsePayloadMap(op.PayloadJson)
		projectID := op.ProjectId
		if projectID == "" {
			if pid, ok := payload["project_id"].(string); ok && pid != "" {
				projectID = pid
			}
		}
		if projectID == "" {
			if accID, ok := payload["account_id"].(string); ok && accID != "" {
				projectID = accID
			}
		}
		if projectID == "" {
			projectID = "default"
		}
		environmentID := op.EnvironmentId
		if environmentID == "" {
			if eid, ok := payload["environment_id"].(string); ok && eid != "" {
				environmentID = eid
			}
		}

		rotRes, err := pgRotator.Rotate(ctx, projectID, environmentID, resID)
		if err != nil {
			return &pb.OperationResponse{
				OperationId:     op.OperationId,
				Status:          "FAILED",
				ErrorCode:       "ROTATE_POSTGRES_FAILED",
				Message:         err.Error(),
				CompletedAtUnix: time.Now().Unix(),
			}, err
		}

		resData := map[string]interface{}{
			"resource_id":      rotRes.ResourceID,
			"project_id":       rotRes.ProjectID,
			"vault_secret_ref": rotRes.VaultSecretRef,
			"container_id":     rotRes.ContainerID,
			"synchronized":     rotRes.Synchronized,
			"status":           "AVAILABLE",
			"node_id":          cfg.NodeID,
		}
		resBytes, _ := json.Marshal(resData)
		return &pb.OperationResponse{
			OperationId:     op.OperationId,
			Status:          "SUCCEEDED",
			ResultJson:      string(resBytes),
			Message:         fmt.Sprintf("PostgreSQL credentials rotated successfully for %s", resID),
			CompletedAtUnix: time.Now().Unix(),
			ProgressPercent: 100,
		}, nil
	}, nil)

	// 11. provision_keyvalue / provision_valkey
	valkeyProvisionHandler := func(ctx context.Context, op *pb.OperationEnvelope) (*pb.OperationResponse, error) {
		resID := extractResourceID(op, "keyvalue_id", "valkey_id")
		payload := parsePayloadMap(op.PayloadJson)

		image := "valkey/valkey:7.2-alpine"
		if img, ok := payload["image"].(string); ok && img != "" {
			image = img
		} else if ver, ok := payload["version"].(string); ok && ver != "" {
			image = fmt.Sprintf("valkey/valkey:%s-alpine", ver)
		}

		hostPort := ""
		if hp, ok := payload["host_port"].(string); ok {
			hostPort = hp
		}

		projectID := op.ProjectId
		if projectID == "" {
			if pid, ok := payload["project_id"].(string); ok && pid != "" {
				projectID = pid
			}
		}
		if projectID == "" {
			if accID, ok := payload["account_id"].(string); ok && accID != "" {
				projectID = accID
			}
		}
		if projectID == "" {
			projectID = "default"
		}

		// Extract environment_id for managed-data network attachment.
		// The control plane embeds it in the operation payload.
		environmentID := op.EnvironmentId
		if environmentID == "" {
			if eid, ok := payload["environment_id"].(string); ok && eid != "" {
				environmentID = eid
			}
		}

		provRes, err := vkProv.ProvisionWithProject(ctx, projectID, environmentID, resID, image, hostPort)
		if err != nil {
			return &pb.OperationResponse{
				OperationId:     op.OperationId,
				Status:          "FAILED",
				ErrorCode:       "PROVISION_VALKEY_FAILED",
				Message:         err.Error(),
				CompletedAtUnix: time.Now().Unix(),
			}, err
		}

		resData := map[string]interface{}{
			"resource_id":      provRes.ResourceID,
			"container_id":     provRes.ContainerID,
			"endpoint":         provRes.Endpoint,
			"vault_secret_ref": provRes.VaultSecretRef,
			"volume_path":      provRes.VolumePath,
			"status":           "AVAILABLE",
			"node_id":          cfg.NodeID,
		}
		resBytes, _ := json.Marshal(resData)

		return &pb.OperationResponse{
			OperationId:     op.OperationId,
			Status:          "SUCCEEDED",
			ResultJson:      string(resBytes),
			Message:         fmt.Sprintf("Valkey container %s provisioned and available", provRes.ContainerID),
			CompletedAtUnix: time.Now().Unix(),
			ProgressPercent: 100,
		}, nil
	}
	registry.Register("provision_keyvalue", valkeyProvisionHandler, nil)
	registry.Register("provision_valkey", valkeyProvisionHandler, nil)

	// 12. start_keyvalue / start_valkey
	valkeyStartHandler := func(ctx context.Context, op *pb.OperationEnvelope) (*pb.OperationResponse, error) {
		resID := extractResourceID(op, "keyvalue_id", "valkey_id")
		containerName := resID
		if !strings.HasPrefix(containerName, "pc-vk-") {
			containerName = fmt.Sprintf("pc-vk-%s", resID)
		}
		if err := vkLC.Start(ctx, containerName); err != nil {
			return &pb.OperationResponse{
				OperationId:     op.OperationId,
				Status:          "FAILED",
				ErrorCode:       "START_VALKEY_FAILED",
				Message:         err.Error(),
				CompletedAtUnix: time.Now().Unix(),
			}, err
		}
		resJSON := fmt.Sprintf(`{"container_id":%q,"status":"AVAILABLE","node_id":%q}`, containerName, cfg.NodeID)
		return &pb.OperationResponse{
			OperationId:     op.OperationId,
			Status:          "SUCCEEDED",
			ResultJson:      resJSON,
			Message:         fmt.Sprintf("Valkey container %s started successfully", containerName),
			CompletedAtUnix: time.Now().Unix(),
		}, nil
	}
	registry.Register("start_keyvalue", valkeyStartHandler, nil)
	registry.Register("start_valkey", valkeyStartHandler, nil)

	// 13. stop_keyvalue / stop_valkey
	valkeyStopHandler := func(ctx context.Context, op *pb.OperationEnvelope) (*pb.OperationResponse, error) {
		resID := extractResourceID(op, "keyvalue_id", "valkey_id")
		containerName := resID
		if !strings.HasPrefix(containerName, "pc-vk-") {
			containerName = fmt.Sprintf("pc-vk-%s", resID)
		}
		if err := vkLC.Stop(ctx, containerName, 10); err != nil {
			return &pb.OperationResponse{
				OperationId:     op.OperationId,
				Status:          "FAILED",
				ErrorCode:       "STOP_VALKEY_FAILED",
				Message:         err.Error(),
				CompletedAtUnix: time.Now().Unix(),
			}, err
		}
		resJSON := fmt.Sprintf(`{"container_id":%q,"status":"STOPPED","node_id":%q}`, containerName, cfg.NodeID)
		return &pb.OperationResponse{
			OperationId:     op.OperationId,
			Status:          "SUCCEEDED",
			ResultJson:      resJSON,
			Message:         fmt.Sprintf("Valkey container %s stopped successfully", containerName),
			CompletedAtUnix: time.Now().Unix(),
		}, nil
	}
	registry.Register("stop_keyvalue", valkeyStopHandler, nil)
	registry.Register("stop_valkey", valkeyStopHandler, nil)

	// 14. restart_keyvalue / restart_valkey
	valkeyRestartHandler := func(ctx context.Context, op *pb.OperationEnvelope) (*pb.OperationResponse, error) {
		resID := extractResourceID(op, "keyvalue_id", "valkey_id")
		containerName := resID
		if !strings.HasPrefix(containerName, "pc-vk-") {
			containerName = fmt.Sprintf("pc-vk-%s", resID)
		}
		if err := vkLC.Restart(ctx, containerName, 10); err != nil {
			return &pb.OperationResponse{
				OperationId:     op.OperationId,
				Status:          "FAILED",
				ErrorCode:       "RESTART_VALKEY_FAILED",
				Message:         err.Error(),
				CompletedAtUnix: time.Now().Unix(),
			}, err
		}
		resJSON := fmt.Sprintf(`{"container_id":%q,"status":"AVAILABLE","node_id":%q}`, containerName, cfg.NodeID)
		return &pb.OperationResponse{
			OperationId:     op.OperationId,
			Status:          "SUCCEEDED",
			ResultJson:      resJSON,
			Message:         fmt.Sprintf("Valkey container %s restarted successfully", containerName),
			CompletedAtUnix: time.Now().Unix(),
		}, nil
	}
	registry.Register("restart_keyvalue", valkeyRestartHandler, nil)
	registry.Register("restart_valkey", valkeyRestartHandler, nil)

	// 15. deprovision_keyvalue / deprovision_valkey
	valkeyDeprovisionHandler := func(ctx context.Context, op *pb.OperationEnvelope) (*pb.OperationResponse, error) {
		resID := extractResourceID(op, "keyvalue_id", "valkey_id")
		containerName := resID
		if !strings.HasPrefix(containerName, "pc-vk-") {
			containerName = fmt.Sprintf("pc-vk-%s", resID)
		}
		if err := vkLC.Remove(ctx, containerName); err != nil {
			return &pb.OperationResponse{
				OperationId:     op.OperationId,
				Status:          "FAILED",
				ErrorCode:       "DEPROVISION_VALKEY_FAILED",
				Message:         err.Error(),
				CompletedAtUnix: time.Now().Unix(),
			}, err
		}
		volDir := filepath.Join(cfg.ResourceDir, "valkey", resID)
		_ = os.RemoveAll(volDir)

		resJSON := fmt.Sprintf(`{"container_id":%q,"status":"DELETED","node_id":%q}`, containerName, cfg.NodeID)
		return &pb.OperationResponse{
			OperationId:     op.OperationId,
			Status:          "SUCCEEDED",
			ResultJson:      resJSON,
			Message:         fmt.Sprintf("Valkey container %s and resources deprovisioned successfully", containerName),
			CompletedAtUnix: time.Now().Unix(),
		}, nil
	}
	registry.Register("deprovision_keyvalue", valkeyDeprovisionHandler, nil)
	registry.Register("deprovision_valkey", valkeyDeprovisionHandler, nil)

	// 16. health_check_keyvalue / health_check_valkey
	valkeyHealthCheckHandler := func(ctx context.Context, op *pb.OperationEnvelope) (*pb.OperationResponse, error) {
		resID := extractResourceID(op, "keyvalue_id", "valkey_id")
		containerName := resID
		if !strings.HasPrefix(containerName, "pc-vk-") {
			containerName = fmt.Sprintf("pc-vk-%s", resID)
		}
		if rt == nil {
			return &pb.OperationResponse{
				OperationId:     op.OperationId,
				Status:          "FAILED",
				ErrorCode:       "RUNTIME_UNAVAILABLE",
				Message:         "container runtime is not available",
				CompletedAtUnix: time.Now().Unix(),
			}, fmt.Errorf("runtime unavailable")
		}
		inspect, err := rt.InspectContainer(ctx, containerName)
		if err != nil {
			return &pb.OperationResponse{
				OperationId:     op.OperationId,
				Status:          "FAILED",
				ErrorCode:       "HEALTH_CHECK_FAILED",
				Message:         fmt.Sprintf("failed to inspect container: %v", err),
				CompletedAtUnix: time.Now().Unix(),
			}, err
		}
		if !inspect.Running {
			return &pb.OperationResponse{
				OperationId:     op.OperationId,
				Status:          "FAILED",
				ErrorCode:       "CONTAINER_NOT_RUNNING",
				Message:         fmt.Sprintf("container %s is not running (state=%s)", containerName, inspect.State),
				CompletedAtUnix: time.Now().Unix(),
			}, fmt.Errorf("container %s is not running", containerName)
		}
		if inspect.Health == "unhealthy" {
			return &pb.OperationResponse{
				OperationId:     op.OperationId,
				Status:          "FAILED",
				ErrorCode:       "CONTAINER_UNHEALTHY",
				Message:         fmt.Sprintf("container %s health status is unhealthy", containerName),
				CompletedAtUnix: time.Now().Unix(),
			}, fmt.Errorf("container %s is unhealthy", containerName)
		}
		return &pb.OperationResponse{
			OperationId:     op.OperationId,
			Status:          "SUCCEEDED",
			Message:         fmt.Sprintf("Valkey container %s is healthy", containerName),
			CompletedAtUnix: time.Now().Unix(),
		}, nil
	}
	registry.Register("health_check_keyvalue", valkeyHealthCheckHandler, nil)
	registry.Register("health_check_valkey", valkeyHealthCheckHandler, nil)

	// 16a. MySQL Operations (provision_mysql, start_mysql, stop_mysql, restart_mysql, deprovision_mysql, health_check_mysql)
	registry.Register("provision_mysql", func(ctx context.Context, op *pb.OperationEnvelope) (*pb.OperationResponse, error) {
		resID := extractResourceID(op, "mysql_id", "database_id")
		payload := parsePayloadMap(op.PayloadJson)

		image := "mysql:8.0"
		if img, ok := payload["image"].(string); ok && img != "" {
			image = img
		} else if ver, ok := payload["version"].(string); ok && ver != "" {
			image = ver
		}

		hostPort := ""
		if hp, ok := payload["host_port"].(string); ok {
			hostPort = hp
		}

		projectID := op.ProjectId
		if projectID == "" {
			if pid, ok := payload["project_id"].(string); ok && pid != "" {
				projectID = pid
			}
		}
		if projectID == "" {
			if accID, ok := payload["account_id"].(string); ok && accID != "" {
				projectID = accID
			}
		}
		if projectID == "" {
			projectID = "default"
		}

		environmentID := op.EnvironmentId
		if environmentID == "" {
			if eid, ok := payload["environment_id"].(string); ok && eid != "" {
				environmentID = eid
			}
		}

		cpuLim, _ := payload["cpu_limit"].(string)
		memLim, _ := payload["memory_limit"].(string)
		var customLimits *runtime.ResourceLimits
		if cpuLim != "" || memLim != "" {
			customLimits = applications.ParseResourceLimits(nil, cpuLim, memLim)
		}

		provRes, err := myProv.ProvisionWithProjectAndLimits(ctx, projectID, environmentID, resID, image, hostPort, customLimits)
		if err != nil {
			return &pb.OperationResponse{
				OperationId:     op.OperationId,
				Status:          "FAILED",
				ErrorCode:       "PROVISION_MYSQL_FAILED",
				Message:         err.Error(),
				CompletedAtUnix: time.Now().Unix(),
			}, err
		}

		resData := map[string]interface{}{
			"resource_id":      provRes.ResourceID,
			"container_id":     provRes.ContainerID,
			"endpoint":         provRes.Endpoint,
			"vault_secret_ref": provRes.VaultSecretRef,
			"volume_path":      provRes.VolumePath,
			"status":           "AVAILABLE",
			"node_id":          cfg.NodeID,
		}
		resBytes, _ := json.Marshal(resData)

		return &pb.OperationResponse{
			OperationId:     op.OperationId,
			Status:          "SUCCEEDED",
			ResultJson:      string(resBytes),
			Message:         fmt.Sprintf("MySQL container %s provisioned and available", provRes.ContainerID),
			CompletedAtUnix: time.Now().Unix(),
			ProgressPercent: 100,
		}, nil
	}, nil)

	registry.Register("start_mysql", func(ctx context.Context, op *pb.OperationEnvelope) (*pb.OperationResponse, error) {
		resID := extractResourceID(op, "mysql_id", "database_id")
		containerName := resID
		if !strings.HasPrefix(containerName, "pc-my-") {
			containerName = fmt.Sprintf("pc-my-%s", resID)
		}
		if err := myLC.Start(ctx, containerName); err != nil {
			return &pb.OperationResponse{
				OperationId:     op.OperationId,
				Status:          "FAILED",
				ErrorCode:       "START_MYSQL_FAILED",
				Message:         err.Error(),
				CompletedAtUnix: time.Now().Unix(),
			}, err
		}
		resJSON := fmt.Sprintf(`{"container_id":%q,"status":"AVAILABLE","node_id":%q}`, containerName, cfg.NodeID)
		return &pb.OperationResponse{
			OperationId:     op.OperationId,
			Status:          "SUCCEEDED",
			ResultJson:      resJSON,
			Message:         fmt.Sprintf("MySQL container %s started successfully", containerName),
			CompletedAtUnix: time.Now().Unix(),
		}, nil
	}, nil)

	registry.Register("stop_mysql", func(ctx context.Context, op *pb.OperationEnvelope) (*pb.OperationResponse, error) {
		resID := extractResourceID(op, "mysql_id", "database_id")
		containerName := resID
		if !strings.HasPrefix(containerName, "pc-my-") {
			containerName = fmt.Sprintf("pc-my-%s", resID)
		}
		if err := myLC.Stop(ctx, containerName, 10); err != nil {
			return &pb.OperationResponse{
				OperationId:     op.OperationId,
				Status:          "FAILED",
				ErrorCode:       "STOP_MYSQL_FAILED",
				Message:         err.Error(),
				CompletedAtUnix: time.Now().Unix(),
			}, err
		}
		resJSON := fmt.Sprintf(`{"container_id":%q,"status":"STOPPED","node_id":%q}`, containerName, cfg.NodeID)
		return &pb.OperationResponse{
			OperationId:     op.OperationId,
			Status:          "SUCCEEDED",
			ResultJson:      resJSON,
			Message:         fmt.Sprintf("MySQL container %s stopped successfully", containerName),
			CompletedAtUnix: time.Now().Unix(),
		}, nil
	}, nil)

	registry.Register("restart_mysql", func(ctx context.Context, op *pb.OperationEnvelope) (*pb.OperationResponse, error) {
		resID := extractResourceID(op, "mysql_id", "database_id")
		containerName := resID
		if !strings.HasPrefix(containerName, "pc-my-") {
			containerName = fmt.Sprintf("pc-my-%s", resID)
		}
		if err := myLC.Restart(ctx, containerName, 10); err != nil {
			return &pb.OperationResponse{
				OperationId:     op.OperationId,
				Status:          "FAILED",
				ErrorCode:       "RESTART_MYSQL_FAILED",
				Message:         err.Error(),
				CompletedAtUnix: time.Now().Unix(),
			}, err
		}
		resJSON := fmt.Sprintf(`{"container_id":%q,"status":"AVAILABLE","node_id":%q}`, containerName, cfg.NodeID)
		return &pb.OperationResponse{
			OperationId:     op.OperationId,
			Status:          "SUCCEEDED",
			ResultJson:      resJSON,
			Message:         fmt.Sprintf("MySQL container %s restarted successfully", containerName),
			CompletedAtUnix: time.Now().Unix(),
		}, nil
	}, nil)

	registry.Register("deprovision_mysql", func(ctx context.Context, op *pb.OperationEnvelope) (*pb.OperationResponse, error) {
		resID := extractResourceID(op, "mysql_id", "database_id")
		containerName := resID
		if !strings.HasPrefix(containerName, "pc-my-") {
			containerName = fmt.Sprintf("pc-my-%s", resID)
		}
		if err := myLC.Remove(ctx, containerName); err != nil {
			return &pb.OperationResponse{
				OperationId:     op.OperationId,
				Status:          "FAILED",
				ErrorCode:       "DEPROVISION_MYSQL_FAILED",
				Message:         err.Error(),
				CompletedAtUnix: time.Now().Unix(),
			}, err
		}
		volDir := filepath.Join(cfg.ResourceDir, "mysql", resID)
		_ = os.RemoveAll(volDir)

		resJSON := fmt.Sprintf(`{"container_id":%q,"status":"DELETED","node_id":%q}`, containerName, cfg.NodeID)
		return &pb.OperationResponse{
			OperationId:     op.OperationId,
			Status:          "SUCCEEDED",
			ResultJson:      resJSON,
			Message:         fmt.Sprintf("MySQL container %s and resources deprovisioned successfully", containerName),
			CompletedAtUnix: time.Now().Unix(),
		}, nil
	}, nil)

	registry.Register("health_check_mysql", func(ctx context.Context, op *pb.OperationEnvelope) (*pb.OperationResponse, error) {
		resID := extractResourceID(op, "mysql_id", "database_id")
		containerName := resID
		if !strings.HasPrefix(containerName, "pc-my-") {
			containerName = fmt.Sprintf("pc-my-%s", resID)
		}
		if rt == nil {
			return &pb.OperationResponse{
				OperationId:     op.OperationId,
				Status:          "FAILED",
				ErrorCode:       "RUNTIME_UNAVAILABLE",
				Message:         "container runtime is not available",
				CompletedAtUnix: time.Now().Unix(),
			}, fmt.Errorf("runtime unavailable")
		}
		inspect, err := rt.InspectContainer(ctx, containerName)
		if err != nil {
			return &pb.OperationResponse{
				OperationId:     op.OperationId,
				Status:          "FAILED",
				ErrorCode:       "HEALTH_CHECK_FAILED",
				Message:         fmt.Sprintf("failed to inspect container: %v", err),
				CompletedAtUnix: time.Now().Unix(),
			}, err
		}
		if !inspect.Running {
			return &pb.OperationResponse{
				OperationId:     op.OperationId,
				Status:          "FAILED",
				ErrorCode:       "CONTAINER_NOT_RUNNING",
				Message:         fmt.Sprintf("container %s is not running (state=%s)", containerName, inspect.State),
				CompletedAtUnix: time.Now().Unix(),
			}, fmt.Errorf("container %s is not running", containerName)
		}
		if inspect.Health == "unhealthy" {
			return &pb.OperationResponse{
				OperationId:     op.OperationId,
				Status:          "FAILED",
				ErrorCode:       "CONTAINER_UNHEALTHY",
				Message:         fmt.Sprintf("container %s health status is unhealthy", containerName),
				CompletedAtUnix: time.Now().Unix(),
			}, fmt.Errorf("container %s is unhealthy", containerName)
		}
		return &pb.OperationResponse{
			OperationId:     op.OperationId,
			Status:          "SUCCEEDED",
			Message:         fmt.Sprintf("MySQL container %s is healthy", containerName),
			CompletedAtUnix: time.Now().Unix(),
		}, nil
	}, nil)

	// 16b. MongoDB Operations (provision_mongodb, start_mongodb, stop_mongodb, restart_mongodb, deprovision_mongodb, health_check_mongodb)
	registry.Register("provision_mongodb", func(ctx context.Context, op *pb.OperationEnvelope) (*pb.OperationResponse, error) {
		resID := extractResourceID(op, "mongodb_id", "database_id")
		payload := parsePayloadMap(op.PayloadJson)

		image := "mongo:7.0"
		if img, ok := payload["image"].(string); ok && img != "" {
			image = img
		} else if ver, ok := payload["version"].(string); ok && ver != "" {
			image = ver
		}

		hostPort := ""
		if hp, ok := payload["host_port"].(string); ok {
			hostPort = hp
		}

		projectID := op.ProjectId
		if projectID == "" {
			if pid, ok := payload["project_id"].(string); ok && pid != "" {
				projectID = pid
			}
		}
		if projectID == "" {
			if accID, ok := payload["account_id"].(string); ok && accID != "" {
				projectID = accID
			}
		}
		if projectID == "" {
			projectID = "default"
		}

		environmentID := op.EnvironmentId
		if environmentID == "" {
			if eid, ok := payload["environment_id"].(string); ok && eid != "" {
				environmentID = eid
			}
		}

		provRes, err := mgProv.ProvisionWithProject(ctx, projectID, environmentID, resID, image, hostPort)
		if err != nil {
			return &pb.OperationResponse{
				OperationId:     op.OperationId,
				Status:          "FAILED",
				ErrorCode:       "PROVISION_MONGODB_FAILED",
				Message:         err.Error(),
				CompletedAtUnix: time.Now().Unix(),
			}, err
		}

		resData := map[string]interface{}{
			"resource_id":      provRes.ResourceID,
			"container_id":     provRes.ContainerID,
			"endpoint":         provRes.Endpoint,
			"replica_set":      provRes.ReplicaSet,
			"vault_secret_ref": provRes.VaultSecretRef,
			"volume_path":      provRes.VolumePath,
			"status":           "AVAILABLE",
			"node_id":          cfg.NodeID,
		}
		resBytes, _ := json.Marshal(resData)

		return &pb.OperationResponse{
			OperationId:     op.OperationId,
			Status:          "SUCCEEDED",
			ResultJson:      string(resBytes),
			Message:         fmt.Sprintf("MongoDB container %s provisioned and available", provRes.ContainerID),
			CompletedAtUnix: time.Now().Unix(),
			ProgressPercent: 100,
		}, nil
	}, nil)

	registry.Register("start_mongodb", func(ctx context.Context, op *pb.OperationEnvelope) (*pb.OperationResponse, error) {
		resID := extractResourceID(op, "mongodb_id", "database_id")
		containerName := resID
		if !strings.HasPrefix(containerName, "pc-mg-") {
			containerName = fmt.Sprintf("pc-mg-%s", resID)
		}
		if err := mgLC.Start(ctx, containerName); err != nil {
			return &pb.OperationResponse{
				OperationId:     op.OperationId,
				Status:          "FAILED",
				ErrorCode:       "START_MONGODB_FAILED",
				Message:         err.Error(),
				CompletedAtUnix: time.Now().Unix(),
			}, err
		}
		resJSON := fmt.Sprintf(`{"container_id":%q,"status":"AVAILABLE","node_id":%q}`, containerName, cfg.NodeID)
		return &pb.OperationResponse{
			OperationId:     op.OperationId,
			Status:          "SUCCEEDED",
			ResultJson:      resJSON,
			Message:         fmt.Sprintf("MongoDB container %s started successfully", containerName),
			CompletedAtUnix: time.Now().Unix(),
		}, nil
	}, nil)

	registry.Register("stop_mongodb", func(ctx context.Context, op *pb.OperationEnvelope) (*pb.OperationResponse, error) {
		resID := extractResourceID(op, "mongodb_id", "database_id")
		containerName := resID
		if !strings.HasPrefix(containerName, "pc-mg-") {
			containerName = fmt.Sprintf("pc-mg-%s", resID)
		}
		if err := mgLC.Stop(ctx, containerName, 10); err != nil {
			return &pb.OperationResponse{
				OperationId:     op.OperationId,
				Status:          "FAILED",
				ErrorCode:       "STOP_MONGODB_FAILED",
				Message:         err.Error(),
				CompletedAtUnix: time.Now().Unix(),
			}, err
		}
		resJSON := fmt.Sprintf(`{"container_id":%q,"status":"STOPPED","node_id":%q}`, containerName, cfg.NodeID)
		return &pb.OperationResponse{
			OperationId:     op.OperationId,
			Status:          "SUCCEEDED",
			ResultJson:      resJSON,
			Message:         fmt.Sprintf("MongoDB container %s stopped successfully", containerName),
			CompletedAtUnix: time.Now().Unix(),
		}, nil
	}, nil)

	registry.Register("restart_mongodb", func(ctx context.Context, op *pb.OperationEnvelope) (*pb.OperationResponse, error) {
		resID := extractResourceID(op, "mongodb_id", "database_id")
		containerName := resID
		if !strings.HasPrefix(containerName, "pc-mg-") {
			containerName = fmt.Sprintf("pc-mg-%s", resID)
		}
		if err := mgLC.Restart(ctx, containerName, 10); err != nil {
			return &pb.OperationResponse{
				OperationId:     op.OperationId,
				Status:          "FAILED",
				ErrorCode:       "RESTART_MONGODB_FAILED",
				Message:         err.Error(),
				CompletedAtUnix: time.Now().Unix(),
			}, err
		}
		resJSON := fmt.Sprintf(`{"container_id":%q,"status":"AVAILABLE","node_id":%q}`, containerName, cfg.NodeID)
		return &pb.OperationResponse{
			OperationId:     op.OperationId,
			Status:          "SUCCEEDED",
			ResultJson:      resJSON,
			Message:         fmt.Sprintf("MongoDB container %s restarted successfully", containerName),
			CompletedAtUnix: time.Now().Unix(),
		}, nil
	}, nil)

	registry.Register("deprovision_mongodb", func(ctx context.Context, op *pb.OperationEnvelope) (*pb.OperationResponse, error) {
		resID := extractResourceID(op, "mongodb_id", "database_id")
		containerName := resID
		if !strings.HasPrefix(containerName, "pc-mg-") {
			containerName = fmt.Sprintf("pc-mg-%s", resID)
		}
		if err := mgLC.Remove(ctx, containerName); err != nil {
			return &pb.OperationResponse{
				OperationId:     op.OperationId,
				Status:          "FAILED",
				ErrorCode:       "DEPROVISION_MONGODB_FAILED",
				Message:         err.Error(),
				CompletedAtUnix: time.Now().Unix(),
			}, err
		}
		volDir := filepath.Join(cfg.ResourceDir, "mongodb", resID)
		_ = os.RemoveAll(volDir)

		resJSON := fmt.Sprintf(`{"container_id":%q,"status":"DELETED","node_id":%q}`, containerName, cfg.NodeID)
		return &pb.OperationResponse{
			OperationId:     op.OperationId,
			Status:          "SUCCEEDED",
			ResultJson:      resJSON,
			Message:         fmt.Sprintf("MongoDB container %s and resources deprovisioned successfully", containerName),
			CompletedAtUnix: time.Now().Unix(),
		}, nil
	}, nil)

	registry.Register("health_check_mongodb", func(ctx context.Context, op *pb.OperationEnvelope) (*pb.OperationResponse, error) {
		resID := extractResourceID(op, "mongodb_id", "database_id")
		containerName := resID
		if !strings.HasPrefix(containerName, "pc-mg-") {
			containerName = fmt.Sprintf("pc-mg-%s", resID)
		}
		if rt == nil {
			return &pb.OperationResponse{
				OperationId:     op.OperationId,
				Status:          "FAILED",
				ErrorCode:       "RUNTIME_UNAVAILABLE",
				Message:         "container runtime is not available",
				CompletedAtUnix: time.Now().Unix(),
			}, fmt.Errorf("runtime unavailable")
		}
		inspect, err := rt.InspectContainer(ctx, containerName)
		if err != nil {
			return &pb.OperationResponse{
				OperationId:     op.OperationId,
				Status:          "FAILED",
				ErrorCode:       "HEALTH_CHECK_FAILED",
				Message:         fmt.Sprintf("failed to inspect container: %v", err),
				CompletedAtUnix: time.Now().Unix(),
			}, err
		}
		if !inspect.Running {
			return &pb.OperationResponse{
				OperationId:     op.OperationId,
				Status:          "FAILED",
				ErrorCode:       "CONTAINER_NOT_RUNNING",
				Message:         fmt.Sprintf("container %s is not running (state=%s)", containerName, inspect.State),
				CompletedAtUnix: time.Now().Unix(),
			}, fmt.Errorf("container %s is not running", containerName)
		}
		if inspect.Health == "unhealthy" {
			return &pb.OperationResponse{
				OperationId:     op.OperationId,
				Status:          "FAILED",
				ErrorCode:       "CONTAINER_UNHEALTHY",
				Message:         fmt.Sprintf("container %s health status is unhealthy", containerName),
				CompletedAtUnix: time.Now().Unix(),
			}, fmt.Errorf("container %s is unhealthy", containerName)
		}
		return &pb.OperationResponse{
			OperationId:     op.OperationId,
			Status:          "SUCCEEDED",
			Message:         fmt.Sprintf("MongoDB container %s is healthy", containerName),
			CompletedAtUnix: time.Now().Unix(),
		}, nil
	}, nil)

	// 17. backup_resource / snapshot_backup
	backupHandler := func(ctx context.Context, op *pb.OperationEnvelope) (*pb.OperationResponse, error) {
		payload := parsePayloadMap(op.PayloadJson)
		resID := extractResourceID(op, "resource_id")
		if resID == "" {
			if rID, ok := payload["resource_id"].(string); ok && rID != "" {
				resID = rID
			}
		}

		resType := ""
		if rtVal, ok := payload["resource_type"].(string); ok && rtVal != "" {
			resType = strings.ToLower(rtVal)
		}

		backupID := ""
		if bID, ok := payload["backup_id"].(string); ok && bID != "" {
			backupID = bID
		} else {
			backupID = fmt.Sprintf("bk-%d", time.Now().UnixNano())
		}

		projectID := op.ProjectId
		if projectID == "" {
			if pid, ok := payload["project_id"].(string); ok && pid != "" {
				projectID = pid
			}
		}
		if projectID == "" {
			if accID, ok := payload["account_id"].(string); ok && accID != "" {
				projectID = accID
			}
		}
		if projectID == "" {
			projectID = "default"
		}

		storageTarget := ""
		if st, ok := payload["storage_target"].(string); ok && st != "" {
			storageTarget = st
		}

		if resID == "" {
			return &pb.OperationResponse{
				OperationId:     op.OperationId,
				Status:          "FAILED",
				ErrorCode:       "INVALID_PAYLOAD",
				Message:         "resource_id is required for backup",
				CompletedAtUnix: time.Now().Unix(),
			}, fmt.Errorf("resource_id is required for backup")
		}

		// 1. Resolve or create encryption key from Vault
		encKey, err := backup.GetOrCreateBackupKey(ctx, vaultClient, resID)
		if err != nil {
			errCode := "ENCRYPTION_KEY_FAILED"
			if vaultClient == nil || strings.Contains(err.Error(), "vault service is unavailable") {
				errCode = "VAULT_UNAVAILABLE"
			}
			return &pb.OperationResponse{
				OperationId:     op.OperationId,
				Status:          "FAILED",
				ErrorCode:       errCode,
				Message:         fmt.Sprintf("failed resolving backup encryption key: %v", err),
				CompletedAtUnix: time.Now().Unix(),
			}, err
		}

		// 2. Perform raw backup based on resource type
		var backupResultPath string
		tempBackupDir := filepath.Join(os.TempDir(), "primecloud-backups", resType, resID)

		switch resType {
		case "postgres", "postgresql", "postgres_instance", "database", "db":
			res, err := postgres.BackupPostgresWithVault(ctx, rt, vaultClient, projectID, resID, tempBackupDir)
			if err != nil {
				return &pb.OperationResponse{
					OperationId:     op.OperationId,
					Status:          "FAILED",
					ErrorCode:       "POSTGRES_BACKUP_FAILED",
					Message:         err.Error(),
					CompletedAtUnix: time.Now().Unix(),
				}, err
			}
			backupResultPath = res.ArtifactPath

		case "valkey", "keyvalue", "redis", "cache":
			res, err := valkey.BackupValkeyWithVault(ctx, rt, vaultClient, cfg.ResourceDir, projectID, resID, tempBackupDir)
			if err != nil {
				return &pb.OperationResponse{
					OperationId:     op.OperationId,
					Status:          "FAILED",
					ErrorCode:       "VALKEY_BACKUP_FAILED",
					Message:         err.Error(),
					CompletedAtUnix: time.Now().Unix(),
				}, err
			}
			backupResultPath = res.ArtifactPath

		case "mysql", "mysql_instance":
			res, err := mysql.BackupMySQLWithVault(ctx, rt, vaultClient, projectID, resID, tempBackupDir)
			if err != nil {
				return &pb.OperationResponse{
					OperationId:     op.OperationId,
					Status:          "FAILED",
					ErrorCode:       "MYSQL_BACKUP_FAILED",
					Message:         err.Error(),
					CompletedAtUnix: time.Now().Unix(),
				}, err
			}
			backupResultPath = res.ArtifactPath

		case "mongodb", "mongo", "mongodb_instance":
			res, err := mongodb.BackupMongoDBWithVault(ctx, rt, vaultClient, projectID, resID, tempBackupDir)
			if err != nil {
				return &pb.OperationResponse{
					OperationId:     op.OperationId,
					Status:          "FAILED",
					ErrorCode:       "MONGODB_BACKUP_FAILED",
					Message:         err.Error(),
					CompletedAtUnix: time.Now().Unix(),
				}, err
			}
			backupResultPath = res.ArtifactPath

		case "valkey_unused":
			res, err := valkey.BackupValkeyWithVault(ctx, rt, vaultClient, cfg.ResourceDir, projectID, resID, tempBackupDir)
			if err != nil {
				return &pb.OperationResponse{
					OperationId:     op.OperationId,
					Status:          "FAILED",
					ErrorCode:       "VALKEY_BACKUP_FAILED",
					Message:         err.Error(),
					CompletedAtUnix: time.Now().Unix(),
				}, err
			}
			backupResultPath = res.ArtifactPath

		case "volume":
			var volDir string
			searchDirs := []string{
				filepath.Join(cfg.ResourceDir, "volumes", resID),
				filepath.Join("/opt/primecloud/resources", "volumes", resID),
				filepath.Join(os.TempDir(), "primecloud-resources", "volumes", resID),
			}
			for _, d := range searchDirs {
				if fi, err := os.Stat(d); err == nil && fi.IsDir() {
					volDir = d
					break
				}
			}

			if volDir == "" {
				return &pb.OperationResponse{
					OperationId:     op.OperationId,
					Status:          "FAILED",
					ErrorCode:       "VOLUME_NOT_FOUND",
					Message:         fmt.Sprintf("volume directory not found for resource %s", resID),
					CompletedAtUnix: time.Now().Unix(),
				}, fmt.Errorf("volume directory not found for resource %s", resID)
			}

			_ = os.MkdirAll(tempBackupDir, 0700)
			backupResultPath = filepath.Join(tempBackupDir, fmt.Sprintf("volume-%s.tar", resID))

			tarFile, err := os.OpenFile(backupResultPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
			if err != nil {
				return &pb.OperationResponse{
					OperationId:     op.OperationId,
					Status:          "FAILED",
					ErrorCode:       "BACKUP_DUMP_FAILED",
					Message:         fmt.Sprintf("failed to create volume tar archive: %v", err),
					CompletedAtUnix: time.Now().Unix(),
				}, err
			}

			tw := tar.NewWriter(tarFile)
			walkErr := filepath.Walk(volDir, func(path string, info os.FileInfo, err error) error {
				if err != nil {
					return err
				}
				relPath, err := filepath.Rel(volDir, path)
				if err != nil {
					return err
				}
				if relPath == "." {
					return nil
				}
				hdr, err := tar.FileInfoHeader(info, "")
				if err != nil {
					return err
				}
				hdr.Name = filepath.ToSlash(relPath)
				if err := tw.WriteHeader(hdr); err != nil {
					return err
				}
				if info.Mode().IsRegular() {
					f, err := os.Open(path)
					if err != nil {
						return err
					}
					defer f.Close()
					if _, err := io.Copy(tw, f); err != nil {
						return err
					}
				}
				return nil
			})
			tw.Close()
			tarFile.Close()

			if walkErr != nil {
				_ = os.Remove(backupResultPath)
				return &pb.OperationResponse{
					OperationId:     op.OperationId,
					Status:          "FAILED",
					ErrorCode:       "BACKUP_DUMP_FAILED",
					Message:         fmt.Sprintf("failed archiving volume files: %v", walkErr),
					CompletedAtUnix: time.Now().Unix(),
				}, walkErr
			}

		default:
			return &pb.OperationResponse{
				OperationId:     op.OperationId,
				Status:          "FAILED",
				ErrorCode:       "UNSUPPORTED_RESOURCE_TYPE",
				Message:         fmt.Sprintf("unsupported resource type for backup: %s", resType),
				CompletedAtUnix: time.Now().Unix(),
			}, fmt.Errorf("unsupported resource type for backup: %s", resType)
		}

		// 3. Package and encrypt the artifact
		targetDir := filepath.Join(cfg.ResourceDir, "backups", resType, resID)
		uploader := backup.NewUploader(a.logger)
		manifest, encFile, err := uploader.PackageAndUpload(ctx, backupID, resID, resType, cfg.NodeID, backupResultPath, encKey, targetDir)

		// Immediately remove plaintext artifact
		_ = os.Remove(backupResultPath)

		if err != nil {
			return &pb.OperationResponse{
				OperationId:     op.OperationId,
				Status:          "FAILED",
				ErrorCode:       "BACKUP_PACKAGING_FAILED",
				Message:         err.Error(),
				CompletedAtUnix: time.Now().Unix(),
			}, err
		}

		// Compute encrypted artifact checksum (SHA-256)
		encChecksum, encSize, err := backup.ComputeSHA256(encFile)
		if err != nil {
			return &pb.OperationResponse{
				OperationId:     op.OperationId,
				Status:          "FAILED",
				ErrorCode:       "CHECKSUM_FAILED",
				Message:         err.Error(),
				CompletedAtUnix: time.Now().Unix(),
			}, err
		}

		storageRef := storageTarget
		if storageRef == "" {
			storageRef = encFile
		} else {
			baseStorage := os.Getenv("PRIMECLOUD_BACKUP_DIR")
			if baseStorage == "" {
				baseStorage = filepath.Join(".primecloud_storage", "backups")
			}
			storagePath := filepath.Join(baseStorage, storageTarget)
			_ = os.MkdirAll(filepath.Dir(storagePath), 0700)
			if srcF, oErr := os.Open(encFile); oErr == nil {
				if dstF, cErr := os.OpenFile(storagePath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600); cErr == nil {
					_, _ = io.Copy(dstF, srcF)
					dstF.Close()
				}
				srcF.Close()
			}
			manifestSource := filepath.Join(targetDir, fmt.Sprintf("%s.manifest.json", backupID))
			manifestTarget := filepath.Join(filepath.Dir(storagePath), fmt.Sprintf("%s.manifest.json", filepath.Base(storagePath)))
			if srcM, oErr := os.Open(manifestSource); oErr == nil {
				if dstM, cErr := os.OpenFile(manifestTarget, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600); cErr == nil {
					_, _ = io.Copy(dstM, srcM)
					dstM.Close()
				}
				srcM.Close()
			}
		}

		// Off-node upload streaming via HTTP PUT if upload_url is provided
		if uploadURL, ok := payload["upload_url"].(string); ok && uploadURL != "" {
			if uErr := uploader.UploadToURL(ctx, uploadURL, encFile); uErr != nil {
				return &pb.OperationResponse{
					OperationId:     op.OperationId,
					Status:          "FAILED",
					ErrorCode:       "UPLOAD_FAILED",
					Message:         fmt.Sprintf("failed uploading artifact to storage: %v", uErr),
					CompletedAtUnix: time.Now().Unix(),
				}, uErr
			}
		}
		if manifestUploadURL, ok := payload["manifest_upload_url"].(string); ok && manifestUploadURL != "" {
			manifestPath := filepath.Join(targetDir, fmt.Sprintf("%s.manifest.json", backupID))
			if uErr := uploader.UploadToURL(ctx, manifestUploadURL, manifestPath); uErr != nil {
				return &pb.OperationResponse{
					OperationId:     op.OperationId,
					Status:          "FAILED",
					ErrorCode:       "MANIFEST_UPLOAD_FAILED",
					Message:         fmt.Sprintf("failed uploading manifest to storage: %v", uErr),
					CompletedAtUnix: time.Now().Unix(),
				}, uErr
			}
		}

		resultMap := map[string]interface{}{
			"status":         "SUCCEEDED",
			"backup_id":      backupID,
			"resource_id":    resID,
			"resource_type":  resType,
			"size_bytes":     encSize,
			"checksum":       encChecksum,
			"storage_ref":    storageRef,
			"manifest_path":  filepath.Join(targetDir, fmt.Sprintf("%s.manifest.json", backupID)),
			"encrypted_path": encFile,
			"original_size":  manifest.OriginalSizeBytes,
			"encrypted_size": manifest.EncryptedSizeBytes,
		}
		resJSON, _ := json.Marshal(resultMap)

		return &pb.OperationResponse{
			OperationId:     op.OperationId,
			Status:          "SUCCEEDED",
			Message:         fmt.Sprintf("Backup %s for %s completed successfully", backupID, resID),
			CompletedAtUnix: time.Now().Unix(),
			ProgressPercent: 100,
			ResultJson:      string(resJSON),
		}, nil
	}
	registry.Register("backup_resource", backupHandler, nil)
	registry.Register("snapshot_backup", backupHandler, nil)

	// 18. start_recovery / restore_recovery
	recoveryHandler := func(ctx context.Context, op *pb.OperationEnvelope) (*pb.OperationResponse, error) {
		payload := parsePayloadMap(op.PayloadJson)
		resID := extractResourceID(op, "resource_id")
		if resID == "" {
			if rID, ok := payload["resource_id"].(string); ok && rID != "" {
				resID = rID
			}
		}

		resType := ""
		if rtVal, ok := payload["resource_type"].(string); ok && rtVal != "" {
			resType = strings.ToLower(rtVal)
		}

		jobID := ""
		if jID, ok := payload["job_id"].(string); ok && jID != "" {
			jobID = jID
		} else {
			jobID = op.OperationId
		}

		projectID := op.ProjectId
		if projectID == "" {
			if pid, ok := payload["project_id"].(string); ok && pid != "" {
				projectID = pid
			}
		}
		if projectID == "" {
			if accID, ok := payload["account_id"].(string); ok && accID != "" {
				projectID = accID
			}
		}
		if projectID == "" {
			projectID = "default"
		}

		storageRef := ""
		if sr, ok := payload["storage_ref"].(string); ok && sr != "" {
			storageRef = sr
		}

		expectedChecksum := ""
		if cs, ok := payload["checksum_sha256"].(string); ok && cs != "" {
			expectedChecksum = cs
		} else if cs, ok := payload["checksum"].(string); ok && cs != "" {
			expectedChecksum = cs
		}

		targetMode := "NEW_INSTANCE"
		if tm, ok := payload["target_mode"].(string); ok && tm != "" {
			targetMode = strings.ToUpper(strings.TrimSpace(tm))
		}

		targetContainerName := ""
		if tcn, ok := payload["target_container_name"].(string); ok && tcn != "" {
			targetContainerName = strings.TrimSpace(tcn)
		}

		confirmOverwrite := false
		if co, ok := payload["confirm_overwrite"].(bool); ok {
			confirmOverwrite = co
		} else if coStr, ok := payload["confirm_overwrite"].(string); ok && strings.EqualFold(strings.TrimSpace(coStr), "true") {
			confirmOverwrite = true
		}

		// Security assertions: Fail closed on safety violations (AC-1.1, AC-1.3, AC-1.9, AC-1.14)
		if sErr := recovery.ValidateRestoreSafety(recovery.RestoreSafetyConfig{
			TargetMode:       targetMode,
			TargetContainer:  targetContainerName,
			ConfirmOverwrite: confirmOverwrite,
			ResourceID:       resID,
		}); sErr != nil {
			errCode := "RESTORE_SAFETY_VIOLATION"
			if strings.Contains(sErr.Error(), "OVERWRITE_CONFIRMATION_REQUIRED") {
				errCode = "OVERWRITE_CONFIRMATION_REQUIRED"
			} else if strings.Contains(sErr.Error(), "TARGET_CONTAINER_REQUIRED") {
				errCode = "TARGET_CONTAINER_REQUIRED"
			} else if strings.Contains(sErr.Error(), "TARGET_CONTAINER_INVALID") {
				errCode = "TARGET_CONTAINER_INVALID"
			}
			return &pb.OperationResponse{
				OperationId:     op.OperationId,
				Status:          "FAILED",
				ErrorCode:       errCode,
				Message:         sErr.Error(),
				CompletedAtUnix: time.Now().Unix(),
			}, sErr
		}

		// 1. Locate encrypted artifact and manifest
		var encPath, manifestPath string
		candidates := []string{
			storageRef,
			filepath.Join(cfg.ResourceDir, "backups", resType, resID, filepath.Base(storageRef)),
			filepath.Join(os.Getenv("PRIMECLOUD_BACKUP_DIR"), storageRef),
			filepath.Join(".primecloud_storage", "backups", storageRef),
		}
		for _, c := range candidates {
			if c == "" {
				continue
			}
			if fi, err := os.Stat(c); err == nil && !fi.IsDir() {
				encPath = c
				dir := filepath.Dir(encPath)
				base := strings.TrimSuffix(filepath.Base(encPath), filepath.Ext(encPath))
				manifestCandidates := []string{
					filepath.Join(dir, fmt.Sprintf("%s.manifest.json", base)),
					filepath.Join(dir, fmt.Sprintf("%s.manifest.json", filepath.Base(encPath))),
					filepath.Join(cfg.ResourceDir, "backups", resType, resID, fmt.Sprintf("%s.manifest.json", base)),
				}
				for _, mc := range manifestCandidates {
					if mfi, mErr := os.Stat(mc); mErr == nil && !mfi.IsDir() {
						manifestPath = mc
						break
					}
				}
				if manifestPath == "" {
					manifestPath = filepath.Join(dir, fmt.Sprintf("%s.manifest.json", base))
				}
				break
			}
		}

		// If artifact not found locally, attempt streaming download from presigned URL
		var tempEncFile, tempManifestFile string
		if encPath == "" {
			if downloadURL, ok := payload["download_url"].(string); ok && downloadURL != "" {
				tmpDir := filepath.Join(os.TempDir(), "primecloud-recovery", op.OperationId)
				_ = os.MkdirAll(tmpDir, 0700)
				tempEncFile = filepath.Join(tmpDir, "artifact.enc")
				if dErr := backup.DownloadFromURL(ctx, downloadURL, tempEncFile); dErr == nil {
					encPath = tempEncFile
					if mURL, ok := payload["manifest_download_url"].(string); ok && mURL != "" {
						tempManifestFile = filepath.Join(tmpDir, "artifact.manifest.json")
						if mdErr := backup.DownloadFromURL(ctx, mURL, tempManifestFile); mdErr == nil {
							manifestPath = tempManifestFile
						}
					}
				}
			}
		}
		if tempEncFile != "" {
			defer os.RemoveAll(filepath.Dir(tempEncFile))
		}

		if encPath == "" {
			return &pb.OperationResponse{
				OperationId:     op.OperationId,
				Status:          "FAILED",
				ErrorCode:       "ARTIFACT_NOT_FOUND",
				Message:         fmt.Sprintf("backup artifact %s not found on node or remote storage", storageRef),
				CompletedAtUnix: time.Now().Unix(),
			}, fmt.Errorf("backup artifact %s not found on node or remote storage", storageRef)
		}

		// 2. Validate Checksum: FAIL CLOSED if mismatch
		if expectedChecksum != "" {
			actualChecksum, _, err := backup.ComputeSHA256(encPath)
			if err != nil {
				return &pb.OperationResponse{
					OperationId:     op.OperationId,
					Status:          "FAILED",
					ErrorCode:       "CHECKSUM_COMPUTATION_FAILED",
					Message:         err.Error(),
					CompletedAtUnix: time.Now().Unix(),
				}, err
			}
			if !strings.EqualFold(actualChecksum, expectedChecksum) {
				errMsg := fmt.Sprintf("checksum mismatch: expected %s, got %s", expectedChecksum, actualChecksum)
				return &pb.OperationResponse{
					OperationId:     op.OperationId,
					Status:          "FAILED",
					ErrorCode:       "CHECKSUM_MISMATCH",
					Message:         errMsg,
					CompletedAtUnix: time.Now().Unix(),
				}, fmt.Errorf("%s", errMsg)
			}
		}

		// 3. Resolve encryption key from Vault
		keyRef := resID
		if kr, ok := payload["encryption_key_ref"].(string); ok && kr != "" {
			keyRef = kr
		}
		encKey, err := backup.GetBackupKey(ctx, vaultClient, keyRef)
		if err != nil {
			return &pb.OperationResponse{
				OperationId:     op.OperationId,
				Status:          "FAILED",
				ErrorCode:       "ENCRYPTION_KEY_FAILED",
				Message:         err.Error(),
				CompletedAtUnix: time.Now().Unix(),
			}, err
		}

		// 4. Reconstruct artifact (decrypt and verify manifest integrity)
		restoreTempDir := filepath.Join(os.TempDir(), "primecloud-restores", jobID)
		reconstructor := recovery.NewReconstructor(rt, a.logger)
		restoredPath, manifest, err := reconstructor.ReconstructArtifact(ctx, encPath, manifestPath, encKey, restoreTempDir)
		if err != nil {
			return &pb.OperationResponse{
				OperationId:     op.OperationId,
				Status:          "FAILED",
				ErrorCode:       "DECRYPTION_FAILED",
				Message:         err.Error(),
				CompletedAtUnix: time.Now().Unix(),
			}, err
		}

		// 5. Apply restore to actual workload
		if resType == "" && manifest != nil {
			resType = manifest.ResourceType
		}
		if manifest != nil {
			manifest.ResourceType = resType
		}

		restoreErr := reconstructor.RestoreToWorkloadWithVault(ctx, manifest, restoredPath, vaultClient, cfg.ResourceDir, projectID, targetContainerName, targetMode)

		// Immediately clean up temporary plaintext restored artifact
		_ = os.Remove(restoredPath)
		_ = os.RemoveAll(restoreTempDir)

		if restoreErr != nil {
			return &pb.OperationResponse{
				OperationId:     op.OperationId,
				Status:          "FAILED",
				ErrorCode:       "RESTORE_EXECUTION_FAILED",
				Message:         restoreErr.Error(),
				CompletedAtUnix: time.Now().Unix(),
			}, restoreErr
		}

		resultMap := map[string]interface{}{
			"status":                "SUCCEEDED",
			"job_id":                jobID,
			"resource_id":           resID,
			"target_mode":           targetMode,
			"target_container_name": targetContainerName,
			"restored_at":           time.Now().UTC().Format(time.RFC3339),
		}
		resJSON, _ := json.Marshal(resultMap)

		return &pb.OperationResponse{
			OperationId:     op.OperationId,
			Status:          "SUCCEEDED",
			Message:         fmt.Sprintf("Recovery job %s for resource %s succeeded", jobID, resID),
			CompletedAtUnix: time.Now().Unix(),
			ProgressPercent: 100,
			ResultJson:      string(resJSON),
		}, nil
	}
	registry.Register("start_recovery", recoveryHandler, nil)
	registry.Register("restore_recovery", recoveryHandler, nil)

	// 19. delete_backup
	deleteBackupHandler := func(ctx context.Context, op *pb.OperationEnvelope) (*pb.OperationResponse, error) {
		payload := parsePayloadMap(op.PayloadJson)
		backupID := ""
		if bID, ok := payload["backup_id"].(string); ok && bID != "" {
			backupID = bID
		} else if op.ResourceId != "" {
			backupID = op.ResourceId
		}

		if backupID == "" {
			return &pb.OperationResponse{
				OperationId:     op.OperationId,
				Status:          "FAILED",
				ErrorCode:       "INVALID_PAYLOAD",
				Message:         "missing backup_id in delete_backup payload",
				CompletedAtUnix: time.Now().Unix(),
			}, fmt.Errorf("missing backup_id in delete_backup payload")
		}

		storageRef := ""
		if sRef, ok := payload["storage_ref"].(string); ok {
			storageRef = sRef
		}

		deletedCount := 0

		// Target filenames to match
		encName := fmt.Sprintf("%s.enc", backupID)
		manifestName := fmt.Sprintf("%s.manifest.json", backupID)

		// 1. Check cfg.ResourceDir/backups
		resourceBackupsDir := filepath.Join(cfg.ResourceDir, "backups")
		if _, err := os.Stat(resourceBackupsDir); err == nil {
			_ = filepath.Walk(resourceBackupsDir, func(path string, info os.FileInfo, err error) error {
				if err != nil || info == nil || info.IsDir() {
					return nil
				}
				name := info.Name()
				if name == encName || name == manifestName || (strings.Contains(name, backupID) && (strings.HasSuffix(name, ".enc") || strings.HasSuffix(name, ".manifest.json"))) {
					if rmErr := os.Remove(path); rmErr == nil {
						deletedCount++
						a.logger.Info("backup_file_removed", "path", path)
					}
				}
				return nil
			})
		}

		// 2. Check .primecloud_storage/backups or PRIMECLOUD_BACKUP_DIR
		baseStorage := os.Getenv("PRIMECLOUD_BACKUP_DIR")
		if baseStorage == "" {
			baseStorage = filepath.Join(".primecloud_storage", "backups")
		}
		if _, err := os.Stat(baseStorage); err == nil {
			_ = filepath.Walk(baseStorage, func(path string, info os.FileInfo, err error) error {
				if err != nil || info == nil || info.IsDir() {
					return nil
				}
				name := info.Name()
				if name == encName || name == manifestName || (strings.Contains(name, backupID) && (strings.HasSuffix(name, ".enc") || strings.HasSuffix(name, ".manifest.json"))) {
					if rmErr := os.Remove(path); rmErr == nil {
						deletedCount++
						a.logger.Info("backup_storage_file_removed", "path", path)
					}
				}
				return nil
			})
		}

		// 3. Check storage_ref specific paths if provided
		if storageRef != "" {
			candidates := []string{
				storageRef,
				fmt.Sprintf("%s.manifest.json", strings.TrimSuffix(storageRef, filepath.Ext(storageRef))),
				filepath.Join(baseStorage, storageRef),
				filepath.Join(filepath.Dir(filepath.Join(baseStorage, storageRef)), fmt.Sprintf("%s.manifest.json", filepath.Base(storageRef))),
				filepath.Join(cfg.ResourceDir, storageRef),
			}
			for _, cPath := range candidates {
				if info, sErr := os.Stat(cPath); sErr == nil && !info.IsDir() {
					if rmErr := os.Remove(cPath); rmErr == nil {
						deletedCount++
						a.logger.Info("backup_storage_ref_file_removed", "path", cPath)
					}
				}
			}
		}

		a.logger.Info("delete_backup_handler_completed", "backup_id", backupID, "storage_ref", storageRef, "deleted_count", deletedCount)

		resultMap := map[string]interface{}{
			"status":        "SUCCEEDED",
			"backup_id":     backupID,
			"deleted_count": deletedCount,
		}
		resJSON, _ := json.Marshal(resultMap)

		return &pb.OperationResponse{
			OperationId:     op.OperationId,
			Status:          "SUCCEEDED",
			Message:         fmt.Sprintf("Backup %s deleted (%d files removed)", backupID, deletedCount),
			CompletedAtUnix: time.Now().Unix(),
			ProgressPercent: 100,
			ResultJson:      string(resJSON),
		}, nil
	}
	registry.Register("delete_backup", deleteBackupHandler, nil)

	// 18. ensure_managed_data_network
	registry.Register("ensure_managed_data_network", func(ctx context.Context, op *pb.OperationEnvelope) (*pb.OperationResponse, error) {
		if netMgr == nil {
			return &pb.OperationResponse{
				OperationId:     op.OperationId,
				Status:          "FAILED",
				ErrorCode:       "NETWORK_MANAGER_NOT_INITIALIZED",
				Message:         "Network manager is not initialized (no Docker runtime?)",
				CompletedAtUnix: time.Now().Unix(),
			}, fmt.Errorf("network manager not initialized")
		}

		environmentID := op.EnvironmentId
		if environmentID == "" {
			payload := parsePayloadMap(op.PayloadJson)
			if eid, ok := payload["environment_id"].(string); ok && eid != "" {
				environmentID = eid
			}
		}

		if environmentID == "" {
			return &pb.OperationResponse{
				OperationId:     op.OperationId,
				Status:          "FAILED",
				ErrorCode:       "MISSING_ENVIRONMENT_ID",
				Message:         "environment_id is required for ensure_managed_data_network",
				CompletedAtUnix: time.Now().Unix(),
			}, fmt.Errorf("missing environment_id")
		}

		_, err := netMgr.EnsureEnvironmentNetwork(ctx, environmentID)
		if err != nil {
			return &pb.OperationResponse{
				OperationId:     op.OperationId,
				Status:          "FAILED",
				ErrorCode:       "ENSURE_NETWORK_FAILED",
				Message:         fmt.Sprintf("Failed to ensure managed data network: %v", err),
				CompletedAtUnix: time.Now().Unix(),
			}, err
		}

		return &pb.OperationResponse{
			OperationId:     op.OperationId,
			Status:          "SUCCEEDED",
			Message:         fmt.Sprintf("Managed data network for environment %s ensured successfully", environmentID),
			CompletedAtUnix: time.Now().Unix(),
			ProgressPercent: 100,
		}, nil
	}, nil)

	// 19. reconcile_managed_data_network
	registry.Register("reconcile_managed_data_network", func(ctx context.Context, op *pb.OperationEnvelope) (*pb.OperationResponse, error) {
		if netMgr == nil {
			return &pb.OperationResponse{
				OperationId:     op.OperationId,
				Status:          "FAILED",
				ErrorCode:       "NETWORK_MANAGER_NOT_INITIALIZED",
				Message:         "Network manager is not initialized",
				CompletedAtUnix: time.Now().Unix(),
			}, fmt.Errorf("network manager not initialized")
		}

		environmentID := op.EnvironmentId
		payload := parsePayloadMap(op.PayloadJson)
		if environmentID == "" {
			if eid, ok := payload["environment_id"].(string); ok && eid != "" {
				environmentID = eid
			}
		}

		if environmentID == "" {
			return &pb.OperationResponse{
				OperationId:     op.OperationId,
				Status:          "FAILED",
				ErrorCode:       "MISSING_ENVIRONMENT_ID",
				Message:         "environment_id is required",
				CompletedAtUnix: time.Now().Unix(),
			}, fmt.Errorf("missing environment_id")
		}

		var expectedContainers map[string][]string
		if expected, ok := payload["expected_containers"].(map[string]interface{}); ok {
			expectedContainers = make(map[string][]string)
			for k, v := range expected {
				if aliases, ok := v.([]interface{}); ok {
					for _, alias := range aliases {
						if a, ok := alias.(string); ok {
							expectedContainers[k] = append(expectedContainers[k], a)
						}
					}
				}
			}
		}

		_, err := netMgr.ReconcileEnvironmentNetwork(ctx, environmentID, expectedContainers)
		if err != nil {
			return &pb.OperationResponse{
				OperationId:     op.OperationId,
				Status:          "FAILED",
				ErrorCode:       "RECONCILE_NETWORK_FAILED",
				Message:         fmt.Sprintf("Failed to reconcile network: %v", err),
				CompletedAtUnix: time.Now().Unix(),
			}, err
		}

		return &pb.OperationResponse{
			OperationId:     op.OperationId,
			Status:          "SUCCEEDED",
			Message:         fmt.Sprintf("Managed data network for environment %s reconciled successfully", environmentID),
			CompletedAtUnix: time.Now().Unix(),
			ProgressPercent: 100,
		}, nil
	}, nil)

	// 20. enable_external_access
	registry.Register("enable_external_access", func(ctx context.Context, op *pb.OperationEnvelope) (*pb.OperationResponse, error) {
		payloadMap := parsePayloadMap(op.PayloadJson)
		resID := op.ResourceId
		if resID == "" {
			resID = extractResourceID(op, "postgres_id", "keyvalue_id", "valkey_id", "mysql_id", "mongodb_id")
		}

		extPort := extractExternalPort(payloadMap)
		if extPort <= 0 || extPort > 65535 {
			return &pb.OperationResponse{
				OperationId:     op.OperationId,
				Status:          "FAILED",
				ErrorCode:       "INVALID_EXTERNAL_PORT",
				Message:         fmt.Sprintf("invalid external port %d (must be between 1 and 65535)", extPort),
				CompletedAtUnix: time.Now().Unix(),
			}, fmt.Errorf("invalid external port %d", extPort)
		}

		engine := ""
		if eng, ok := payloadMap["engine"].(string); ok {
			engine = strings.ToLower(eng)
		}
		opType := strings.ToLower(op.OperationType)
		resLower := strings.ToLower(resID)

		targetPort := 5432
		var containerCandidates []string

		if engine == "mysql" || strings.Contains(opType, "mysql") || strings.Contains(resLower, "mysql") || strings.HasPrefix(resLower, "my-") || strings.HasPrefix(resLower, "pc-my-") {
			targetPort = 3306
			containerCandidates = []string{
				fmt.Sprintf("pc-my-%s", resID),
				resID,
			}
		} else if engine == "mongodb" || engine == "mongo" || strings.Contains(opType, "mongodb") || strings.Contains(opType, "mongo") || strings.Contains(resLower, "mongodb") || strings.Contains(resLower, "mongo") || strings.HasPrefix(resLower, "mg-") || strings.HasPrefix(resLower, "pc-mg-") {
			targetPort = 27017
			containerCandidates = []string{
				fmt.Sprintf("pc-mg-%s", resID),
				resID,
			}
		} else if engine == "valkey" || engine == "redis" || strings.Contains(opType, "valkey") || strings.Contains(opType, "keyvalue") || strings.Contains(resLower, "vk") {
			targetPort = 6379
			containerCandidates = []string{
				fmt.Sprintf("pc-vk-%s", resID),
				resID,
			}
		} else {
			targetPort = 5432
			containerCandidates = []string{
				fmt.Sprintf("pc-pg-%s", resID),
				resID,
			}
		}

		if tp, ok := payloadMap["target_port"].(float64); ok && int(tp) > 0 {
			targetPort = int(tp)
		} else if tp, ok := payloadMap["target_port"].(int); ok && tp > 0 {
			targetPort = tp
		}

		// Resolve target container IP via container runtime inspection
		containerIP := ""
		if cIP, ok := payloadMap["container_ip"].(string); ok && cIP != "" {
			containerIP = cIP
		}

		if containerIP == "" && rt != nil {
			for _, cName := range containerCandidates {
				if insp, err := rt.InspectContainer(ctx, cName); err == nil && insp != nil {
					if insp.IPAddress != "" {
						containerIP = insp.IPAddress
					}
					break
				}
			}
		}

		if containerIP == "" {
			containerIP = "127.0.0.1"
		}

		routeCfg := &haproxy.TCPRouteConfig{
			ID:          resID,
			Port:        extPort,
			ContainerIP: containerIP,
			TargetPort:  targetPort,
		}

		if err := haproxyMgr.ConfigureTCPRoute(ctx, routeCfg); err != nil {
			return &pb.OperationResponse{
				OperationId:     op.OperationId,
				Status:          "FAILED",
				ErrorCode:       "HAPROXY_CONFIG_FAILED",
				Message:         err.Error(),
				CompletedAtUnix: time.Now().Unix(),
			}, err
		}

		resData := map[string]interface{}{
			"resource_id": resID,
			"port":        extPort,
			"status":      "ENABLED",
		}
		resJSON, _ := json.Marshal(resData)

		return &pb.OperationResponse{
			OperationId:     op.OperationId,
			Status:          "SUCCEEDED",
			ResultJson:      string(resJSON),
			Message:         fmt.Sprintf("External access enabled for %s on port %d via HAProxy TCP gateway", resID, extPort),
			CompletedAtUnix: time.Now().Unix(),
		}, nil
	}, nil)

	// 21. disable_external_access
	registry.Register("disable_external_access", func(ctx context.Context, op *pb.OperationEnvelope) (*pb.OperationResponse, error) {
		resID := op.ResourceId
		if resID == "" {
			resID = extractResourceID(op, "postgres_id", "keyvalue_id", "valkey_id", "mysql_id", "mongodb_id")
		}

		if err := haproxyMgr.RemoveTCPRoute(ctx, resID); err != nil {
			return &pb.OperationResponse{
				OperationId:     op.OperationId,
				Status:          "FAILED",
				ErrorCode:       "HAPROXY_REMOVE_FAILED",
				Message:         err.Error(),
				CompletedAtUnix: time.Now().Unix(),
			}, err
		}

		resData := map[string]interface{}{
			"resource_id": resID,
			"status":      "DISABLED",
		}
		resJSON, _ := json.Marshal(resData)

		return &pb.OperationResponse{
			OperationId:     op.OperationId,
			Status:          "SUCCEEDED",
			ResultJson:      string(resJSON),
			Message:         fmt.Sprintf("External access disabled for %s via HAProxy TCP gateway", resID),
			CompletedAtUnix: time.Now().Unix(),
		}, nil
	}, nil)

	// 22. reconcile_external_access
	registry.Register("reconcile_external_access", func(ctx context.Context, op *pb.OperationEnvelope) (*pb.OperationResponse, error) {
		payloadMap := parsePayloadMap(op.PayloadJson)
		resID := op.ResourceId
		if resID == "" {
			resID = extractResourceID(op, "postgres_id", "keyvalue_id", "valkey_id")
		}

		extPort := extractExternalPort(payloadMap)
		if extPort > 0 {
			isPostgres := !strings.Contains(strings.ToLower(op.OperationType), "valkey") &&
				!strings.Contains(strings.ToLower(op.OperationType), "keyvalue") &&
				!strings.Contains(strings.ToLower(resID), "vk")

			targetPort := 6379
			if isPostgres {
				targetPort = 5432
			}
			if tp, ok := payloadMap["target_port"].(float64); ok && int(tp) > 0 {
				targetPort = int(tp)
			} else if tp, ok := payloadMap["target_port"].(int); ok && tp > 0 {
				targetPort = tp
			}

			containerIP := ""
			if cIP, ok := payloadMap["container_ip"].(string); ok && cIP != "" {
				containerIP = cIP
			}

			if containerIP == "" && rt != nil {
				var containerCandidates []string
				if isPostgres {
					containerCandidates = []string{
						fmt.Sprintf("pc-pg-%s", resID),
						resID,
					}
				} else {
					containerCandidates = []string{
						fmt.Sprintf("pc-vk-%s", resID),
						resID,
					}
				}

				for _, cName := range containerCandidates {
					if insp, err := rt.InspectContainer(ctx, cName); err == nil && insp != nil {
						if insp.IPAddress != "" {
							containerIP = insp.IPAddress
						}
						break
					}
				}
			}

			if containerIP == "" {
				containerIP = "127.0.0.1"
			}

			routeCfg := &haproxy.TCPRouteConfig{
				ID:          resID,
				Port:        extPort,
				ContainerIP: containerIP,
				TargetPort:  targetPort,
			}

			if err := haproxyMgr.ConfigureTCPRoute(ctx, routeCfg); err != nil {
				return &pb.OperationResponse{
					OperationId:     op.OperationId,
					Status:          "FAILED",
					ErrorCode:       "HAPROXY_CONFIG_FAILED",
					Message:         err.Error(),
					CompletedAtUnix: time.Now().Unix(),
				}, err
			}
		}

		return &pb.OperationResponse{
			OperationId:     op.OperationId,
			Status:          "SUCCEEDED",
			Message:         fmt.Sprintf("External access reconciled for %s via HAProxy TCP gateway", resID),
			CompletedAtUnix: time.Now().Unix(),
		}, nil
	}, nil)

	shellMgr := terminal.NewDatabaseShellManager(rt, a.logger)

	// 23. create_shell_session
	registry.Register("create_shell_session", func(ctx context.Context, op *pb.OperationEnvelope) (*pb.OperationResponse, error) {
		var cfg terminal.SessionConfig
		if err := json.Unmarshal([]byte(op.PayloadJson), &cfg); err != nil {
			return &pb.OperationResponse{
				OperationId:     op.OperationId,
				Status:          "FAILED",
				ErrorCode:       "INVALID_PAYLOAD",
				Message:         err.Error(),
				CompletedAtUnix: time.Now().Unix(),
			}, err
		}

		if cfg.SessionID == "" {
			cfg.SessionID = op.OperationId
		}
		if cfg.ResourceID == "" {
			cfg.ResourceID = op.ResourceId
		}

		sess, err := shellMgr.CreateSession(ctx, &cfg)
		if err != nil {
			return &pb.OperationResponse{
				OperationId:     op.OperationId,
				Status:          "FAILED",
				ErrorCode:       "SHELL_CREATE_FAILED",
				Message:         err.Error(),
				CompletedAtUnix: time.Now().Unix(),
			}, err
		}

		return &pb.OperationResponse{
			OperationId:     op.OperationId,
			Status:          "SUCCEEDED",
			Message:         fmt.Sprintf("Shell session %s created", sess.SessionID),
			CompletedAtUnix: time.Now().Unix(),
		}, nil
	}, nil)
	// Register alias for Control Plane compatibility
	registry.Register("shell_session_create", func(ctx context.Context, op *pb.OperationEnvelope) (*pb.OperationResponse, error) {
		h, _, ok := registry.Get("create_shell_session")
		if !ok {
			return nil, fmt.Errorf("create_shell_session handler not found")
		}
		return h(ctx, op)
	}, nil)

	// 24. close_shell_session
	registry.Register("close_shell_session", func(ctx context.Context, op *pb.OperationEnvelope) (*pb.OperationResponse, error) {
		payload := parsePayloadMap(op.PayloadJson)
		sessionID := op.ResourceId
		if sid, ok := payload["session_id"].(string); ok && sid != "" {
			sessionID = sid
		}

		err := shellMgr.CloseSession(sessionID, "closed_by_request")
		if err != nil && err != terminal.ErrSessionNotFound {
			return &pb.OperationResponse{
				OperationId:     op.OperationId,
				Status:          "FAILED",
				ErrorCode:       "SHELL_CLOSE_FAILED",
				Message:         err.Error(),
				CompletedAtUnix: time.Now().Unix(),
			}, err
		}

		return &pb.OperationResponse{
			OperationId:     op.OperationId,
			Status:          "SUCCEEDED",
			Message:         fmt.Sprintf("Shell session %s closed", sessionID),
			CompletedAtUnix: time.Now().Unix(),
		}, nil
	}, nil)

	// Register canonical PostgreSQL migration operations (migration-contract-v1)
	migMgr := postgres.NewMigrationManager(rt, vaultClient, cfg.ResourceDir, a.logger)
	operations.RegisterMigrationOperations(registry, migMgr, a.logger)

	locks := operations.NewLockManager()
	idempotency := operations.NewIdempotencyTracker(24 * time.Hour)
	a.dispatcher = operations.NewDispatcher(registry, locks, idempotency, a.logger)

	// Initialize Valkey Queue Consumer
	a.valkeyConsumer = transport.NewValkeyConsumer(cfg.QueueURL, cfg.NodeID, a.dispatcher, a.logger)

	// Initialize continuous telemetry routines
	a.metricsCollector = metrics.NewCollectorWithAuth(
		15*time.Second,
		cfg.NodeID,
		cfg.AgentID,
		rt,
		cfg.ControlPlaneHTTPURL,
		cfg.AgentKey,
		a.logger,
	)
	a.eventsWatcher = runtime.NewEventsWatcher(runtime.EventsWatcherConfig{
		Runtime:         rt,
		ControlPlaneURL: cfg.ControlPlaneHTTPURL,
		AgentKey:        cfg.AgentKey,
		NodeID:          cfg.NodeID,
		SystemLogSink: func(resourceType, resourceID, deploymentID, containerID, severity, message string, structuredData map[string]interface{}, ts time.Time) {
			if a.logHarvester == nil {
				return
			}
			tsCopy := ts
			a.logHarvester.EnqueueLog(logs.LogItem{
				ResourceType:   resourceType,
				ResourceID:     resourceID,
				DeploymentID:   deploymentID,
				ContainerID:    containerID,
				Stream:         logs.StreamSystem,
				Severity:       severity,
				Message:        message,
				StructuredData: structuredData,
				Timestamp:      &tsCopy,
			})
		},
		LogTailExtractor: func(ctx context.Context, containerID string, maxLines int) string {
			raw := applications.ExtractContainerCrashLogs(ctx, rt, containerID)
			return tailLastLines(raw, maxLines)
		},
		Logger: a.logger,
	})

	// Initialize real database PTY shell streaming service if configured
	if cfg.ShellListenAddr != "" {
		if dockerRT, ok := rt.(*runtime.DockerRuntime); ok && dockerRT != nil {
			dockerAdapter := terminal.NewDockerRuntimeAdapter(dockerRT)
			ptyRuntime := terminal.NewRealDatabaseShellRuntime(dockerAdapter, a.logger)
			factory := transport.NewDefaultShellSessionFactory(ptyRuntime)
			a.shellServer = transport.NewDatabaseShellServer(transport.ShellServerConfig{
				Factory:        factory,
				ExpectedNodeID: cfg.NodeID,
				Logger:         a.logger,
			})
		}
	}

	return a, nil
}

// Start boots the agent subsystems and runs the lifecycle loop.
func (a *Agent) Start(parentCtx context.Context) error {
	a.ctx, a.cancel = context.WithCancel(parentCtx)
	a.logger.Info("primecloud_agent_starting",
		"node_id", a.cfg.NodeID,
		"queue_url", a.cfg.QueueURL,
		"control_plane_url", a.cfg.ControlPlaneURL,
		"control_plane_http_url", a.cfg.ControlPlaneHTTPURL,
		"vault_addr", a.cfg.VaultAddr,
		"cert_dir", a.cfg.CertDir,
		"log_level", a.cfg.LogLevel.String(),
	)

	// Boot background Valkey Queue Consumer routine
	if a.valkeyConsumer != nil {
		a.wg.Add(1)
		go func() {
			defer a.wg.Done()
			_ = a.valkeyConsumer.Start(a.ctx)
		}()
	}

	// Boot background telemetry collector routines
	if a.metricsCollector != nil {
		a.wg.Add(1)
		go func() {
			defer a.wg.Done()
			a.metricsCollector.Start(a.ctx)
		}()
	}
	if a.logHarvester != nil {
		a.wg.Add(1)
		go func() {
			defer a.wg.Done()
			a.logHarvester.Start(a.ctx)
		}()
	}
	if a.eventsWatcher != nil {
		a.wg.Add(1)
		go func() {
			defer a.wg.Done()
			a.eventsWatcher.Start(a.ctx)
		}()
	}

	// Boot background gRPC ShellService server routine if configured
	if a.shellServer != nil && a.cfg.ShellListenAddr != "" {
		ln, err := net.Listen("tcp", a.cfg.ShellListenAddr)
		if err != nil {
			a.logger.Error("shell_grpc_listener_failed", "addr", a.cfg.ShellListenAddr, "error", err)
		} else {
			a.shellListener = ln
			grpcSrv := grpc.NewServer()
			pb.RegisterShellServiceServer(grpcSrv, a.shellServer)
			a.shellGRPCServer = grpcSrv
			a.wg.Add(1)
			go func() {
				defer a.wg.Done()
				a.logger.Info("shell_grpc_server_listening", "addr", a.cfg.ShellListenAddr)
				if err := grpcSrv.Serve(ln); err != nil && err != grpc.ErrServerStopped {
					a.logger.Error("shell_grpc_server_error", "error", err)
				}
			}()
		}
	}

	a.state.Store(StateReady)
	a.logger.Info("primecloud_agent_ready", "state", string(StateReady))

	// Keep running until context cancellation
	<-a.ctx.Done()
	return a.Stop()
}

// Stop gracefully shuts down the agent daemon and waits for background routines.
func (a *Agent) Stop() error {
	var err error
	a.stopOnce.Do(func() {
		a.logger.Info("primecloud_agent_stopping")
		a.state.Store(StateStopping)

		if a.cancel != nil {
			a.cancel()
		}

		if a.shellGRPCServer != nil {
			a.logger.Info("shell_grpc_server_stopping")
			a.shellGRPCServer.GracefulStop()
		}

		done := make(chan struct{})
		go func() {
			a.wg.Wait()
			close(done)
		}()

		select {
		case <-done:
			a.logger.Info("primecloud_agent_stopped_cleanly")
		case <-time.After(5 * time.Second):
			a.logger.Warn("primecloud_agent_stop_timeout_exceeded")
			err = fmt.Errorf("graceful shutdown timed out")
		}

		a.state.Store(StateStopped)
	})
	return err
}

// State returns the current lifecycle state of the agent.
func (a *Agent) State() State {
	if s, ok := a.state.Load().(State); ok {
		return s
	}
	return StateStopped
}

// Config returns the active agent configuration.
func (a *Agent) Config() *Config {
	return a.cfg
}

// Logger returns the configured logger.
func (a *Agent) Logger() *slog.Logger {
	return a.logger
}

// Dispatcher returns the configured operation dispatcher.
func (a *Agent) Dispatcher() *operations.Dispatcher {
	return a.dispatcher
}

// LogHarvester returns the configured log harvester.
func (a *Agent) LogHarvester() *logs.Harvester {
	return a.logHarvester
}

func extractResourceID(op *pb.OperationEnvelope, fallbackKeys ...string) string {
	if op.ResourceId != "" {
		return op.ResourceId
	}
	if op.PayloadJson != "" {
		var m map[string]interface{}
		if err := json.Unmarshal([]byte(op.PayloadJson), &m); err == nil {
			for _, k := range fallbackKeys {
				if v, ok := m[k].(string); ok && v != "" {
					return v
				}
			}
			if v, ok := m["resource_id"].(string); ok && v != "" {
				return v
			}
		}
	}
	return op.OperationId
}

func resolveAppContainerTarget(ctx context.Context, rt runtime.ContainerRuntime, op *pb.OperationEnvelope) string {
	payload := parsePayloadMap(op.PayloadJson)
	if cID, ok := payload["container_id"].(string); ok && cID != "" {
		if inspect, err := rt.InspectContainer(ctx, cID); err == nil && inspect != nil {
			return cID
		}
	}

	target := op.ResourceId
	if target != "" {
		if inspect, err := rt.InspectContainer(ctx, target); err == nil && inspect != nil {
			return target
		}
		// Try standard pc-app- prefix for application UUIDs
		prefixed := fmt.Sprintf("pc-app-%s", target)
		if inspect, err := rt.InspectContainer(ctx, prefixed); err == nil && inspect != nil {
			return prefixed
		}
	}

	if cID, ok := payload["container_id"].(string); ok && cID != "" {
		return cID
	}
	if target != "" {
		return fmt.Sprintf("pc-app-%s", target)
	}
	return target
}

func parsePayloadMap(payloadJSON string) map[string]interface{} {
	m := make(map[string]interface{})
	if payloadJSON != "" {
		_ = json.Unmarshal([]byte(payloadJSON), &m)
		if innerJSON, ok := m["payload_json"].(string); ok && strings.TrimSpace(innerJSON) != "" {
			var innerMap map[string]interface{}
			if err := json.Unmarshal([]byte(innerJSON), &innerMap); err == nil {
				for k, v := range innerMap {
					if _, exists := m[k]; !exists {
						m[k] = v
					}
				}
			}
		}
	}
	return m
}

func isExternalAccessEnabled(payload map[string]interface{}) bool {
	if val, ok := payload["external_access"]; ok {
		switch v := val.(type) {
		case bool:
			return v
		case string:
			lower := strings.ToLower(strings.TrimSpace(v))
			return lower == "true" || lower == "enabled" || lower == "1"
		case map[string]interface{}:
			if en, ok := v["enabled"].(bool); ok {
				return en
			}
			if enStr, ok := v["enabled"].(string); ok {
				lower := strings.ToLower(strings.TrimSpace(enStr))
				return lower == "true" || lower == "enabled" || lower == "1"
			}
		}
	}
	if val, ok := payload["enable_external_access"]; ok {
		switch v := val.(type) {
		case bool:
			return v
		case string:
			lower := strings.ToLower(strings.TrimSpace(v))
			return lower == "true" || lower == "enabled" || lower == "1"
		}
	}
	return false
}

func extractExternalPort(payload map[string]interface{}) int {
	extract := func(v interface{}) int {
		switch val := v.(type) {
		case float64:
			return int(val)
		case int:
			return val
		case string:
			if p, err := strconv.Atoi(strings.TrimSpace(val)); err == nil {
				return p
			}
		}
		return 0
	}

	if p, ok := payload["external_port"]; ok {
		return extract(p)
	}
	if p, ok := payload["port"]; ok {
		return extract(p)
	}
	if extMap, ok := payload["external_access"].(map[string]interface{}); ok {
		if p, ok := extMap["port"]; ok {
			return extract(p)
		}
		if p, ok := extMap["external_port"]; ok {
			return extract(p)
		}
	}
	return 0
}

func tailLastLines(raw string, maxLines int) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || maxLines <= 0 {
		return ""
	}
	lines := strings.Split(trimmed, "\n")
	if len(lines) <= maxLines {
		return trimmed
	}
	return strings.Join(lines[len(lines)-maxLines:], "\n")
}
