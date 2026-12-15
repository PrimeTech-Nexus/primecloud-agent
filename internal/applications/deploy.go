// Package applications manages customer application lifecycle, deployment, health verification, and secrets injection.
package applications

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"github.com/primecloud/primecloud-agent/internal/logs"
	"github.com/primecloud/primecloud-agent/internal/network"
	"github.com/primecloud/primecloud-agent/internal/runtime"
	"github.com/primecloud/primecloud-agent/internal/vault"
)

// VolumeMount defines host-to-container filesystem mount mapping.
type VolumeMount struct {
	HostPath  string `json:"host_path"`
	MountPath string `json:"mount_path"`
	ReadOnly  bool   `json:"read_only"`
}

// DeployPayload defines the JSON payload schema for deploy_application operations.
type DeployPayload struct {
	DeploymentID     string                  `json:"deployment_id"`
	Image            string                  `json:"image"`
	ImageReference   string                  `json:"image_reference"`
	ImageDigest      string                  `json:"image_digest"`
	Env              map[string]string       `json:"env"`
	EnvVars          map[string]string       `json:"env_vars"`    // Backwards-compatible combined environment map
	SecretRefs       map[string]string       `json:"secret_refs"` // ENV_VAR_NAME -> "path/in/vault#key"
	Port             interface{}             `json:"port"`
	Ports            interface{}             `json:"ports"`
	Command          []string                `json:"command"`
	HealthCheckCmd   []string                `json:"health_check_cmd"`
	HealthTimeoutSec int                     `json:"health_timeout_sec"`
	Limits           *runtime.ResourceLimits `json:"limits"`
	CPULimit         string                  `json:"cpu_limit"`
	MemoryLimit      string                  `json:"memory_limit"`
	Volumes          []VolumeMount           `json:"volumes"`
	Binds            []string                `json:"binds"`
}

// ParseResourceLimits parses cpu_limit and memory_limit strings if Limits object is not provided.
func ParseResourceLimits(limits *runtime.ResourceLimits, cpuStr, memStr string) *runtime.ResourceLimits {
	return parseResourceLimitsImpl(limits, cpuStr, memStr)
}

func parseResourceLimits(limits *runtime.ResourceLimits, cpuStr, memStr string) *runtime.ResourceLimits {
	return parseResourceLimitsImpl(limits, cpuStr, memStr)
}

func parseResourceLimitsImpl(limits *runtime.ResourceLimits, cpuStr, memStr string) *runtime.ResourceLimits {
	if limits != nil && (limits.MemoryBytes > 0 || limits.NanoCPUs > 0) {
		res := *limits
		if res.MemorySwap == 0 && res.MemoryBytes > 0 {
			res.MemorySwap = res.MemoryBytes // No extra swap by default
		}
		if res.PidsLimit == 0 {
			res.PidsLimit = 256
		}
		if res.CPUShares == 0 {
			res.CPUShares = 1024
		}
		return &res
	}

	res := runtime.DefaultResourceLimits()

	// Parse MemoryLimit string e.g. "512M", "512Mi", "1G", "1Gi", "1024", "2048M"
	if trimmed := strings.TrimSpace(memStr); trimmed != "" {
		upper := strings.ToUpper(trimmed)
		var bytes int64
		if strings.HasSuffix(upper, "GI") || strings.HasSuffix(upper, "GB") {
			numPart := strings.TrimRight(upper, "GIB")
			if val, err := strconv.ParseFloat(strings.TrimSpace(numPart), 64); err == nil && val > 0 {
				bytes = int64(val * 1024 * 1024 * 1024)
			}
		} else if strings.HasSuffix(upper, "G") {
			numPart := strings.TrimSuffix(upper, "G")
			if val, err := strconv.ParseFloat(strings.TrimSpace(numPart), 64); err == nil && val > 0 {
				bytes = int64(val * 1024 * 1024 * 1024)
			}
		} else if strings.HasSuffix(upper, "MI") || strings.HasSuffix(upper, "MB") {
			numPart := strings.TrimRight(upper, "MIB")
			if val, err := strconv.ParseFloat(strings.TrimSpace(numPart), 64); err == nil && val > 0 {
				bytes = int64(val * 1024 * 1024)
			}
		} else if strings.HasSuffix(upper, "M") {
			numPart := strings.TrimSuffix(upper, "M")
			if val, err := strconv.ParseFloat(strings.TrimSpace(numPart), 64); err == nil && val > 0 {
				bytes = int64(val * 1024 * 1024)
			}
		} else if val, err := strconv.ParseInt(upper, 10, 64); err == nil && val > 0 {
			// Bare integer - if < 10000 assume MB, else assume bytes
			if val < 10000 {
				bytes = val * 1024 * 1024
			} else {
				bytes = val
			}
		}
		if bytes > 0 {
			res.MemoryBytes = bytes
			res.MemorySwap = bytes
		}
	}

	// Parse CPULimit string e.g. "0.5", "1", "2000m", "500m"
	if trimmed := strings.TrimSpace(cpuStr); trimmed != "" {
		lower := strings.ToLower(trimmed)
		if strings.HasSuffix(lower, "m") {
			millisStr := strings.TrimSuffix(lower, "m")
			if val, err := strconv.ParseFloat(millisStr, 64); err == nil && val > 0 {
				res.NanoCPUs = int64(val * 1e6)
			}
		} else if val, err := strconv.ParseFloat(lower, 64); err == nil && val > 0 {
			res.NanoCPUs = int64(val * 1e9)
		}
	}

	return res
}

// Deployer orchestrates deployment, secret resolution, and container execution.
type Deployer struct {
	rt           runtime.ContainerRuntime
	vaultClient  *vault.Client
	netMgr       *network.Manager
	logHarvester *logs.Harvester
	logger       *slog.Logger
}

// NewDeployer constructs a Deployer instance.
func NewDeployer(rt runtime.ContainerRuntime, vaultClient *vault.Client, logger *slog.Logger) *Deployer {
	if logger == nil {
		logger = slog.Default()
	}
	return &Deployer{
		rt:          rt,
		vaultClient: vaultClient,
		logger:      logger.With("component", "application_deployer"),
	}
}

// SetNetworkManager sets the ManagedDataNetworkManager for environment network attachment.
func (d *Deployer) SetNetworkManager(mgr *network.Manager) {
	d.netMgr = mgr
}

// SetLogHarvester attaches a log Harvester for emitting deploy-stage system logs and flushing crash logs before removal.
func (d *Deployer) SetLogHarvester(h *logs.Harvester) {
	d.logHarvester = h
}

func (d *Deployer) emitStageLog(appID, instanceID, containerID, stage, severity, msg string, extra map[string]interface{}) {
	if d.logHarvester == nil {
		return
	}
	d.logHarvester.EmitDeployLog(appID, instanceID, containerID, stage, severity, msg, extra)
}

// Deploy executes the deploy_application operation workflow.
func (d *Deployer) Deploy(
	ctx context.Context,
	projectID, environmentID, appID, instanceID string,
	payloadJSON string,
) (string, error) {
	var payload DeployPayload
	if err := json.Unmarshal([]byte(payloadJSON), &payload); err != nil {
		return "", fmt.Errorf("failed to parse deploy payload: %w", err)
	}

	// Canonical image resolution
	imageToPull := strings.TrimSpace(payload.Image)
	if strings.HasPrefix(imageToPull, "sha256:") {
		imageToPull = ""
	}

	if imageToPull == "" {
		ref := strings.TrimSpace(payload.ImageReference)
		if ref != "" && !strings.HasPrefix(ref, "sha256:") {
			imageToPull = ref
		}
	}

	if imageToPull == "" {
		trimmedDigest := strings.TrimSpace(payload.ImageDigest)
		if trimmedDigest != "" && !strings.HasPrefix(trimmedDigest, "sha256:") {
			imageToPull = trimmedDigest
		}
	}

	if imageToPull == "" {
		return "", fmt.Errorf("invalid image reference: bare sha256 digest is not pullable; canonical registry reference required")
	}

	imageToRun := imageToPull

	d.logger.Info("application_deploy_starting",
		"project_id", projectID,
		"application_id", appID,
		"instance_id", instanceID,
		"image", imageToRun,
	)

	// 1. Resolve environment variables and Vault secrets
	finalEnv := make(map[string]string)

	// Populate from normal env map
	for k, v := range payload.Env {
		finalEnv[k] = v
	}

	// Populate from backwards-compatible env_vars map if not already present
	for k, v := range payload.EnvVars {
		if _, exists := finalEnv[k]; !exists {
			finalEnv[k] = v
		}
	}

	// Consolidate secret references: from secret_refs map and any embedded "vault:" prefixes
	secretRefs := make(map[string]string)
	for k, ref := range payload.SecretRefs {
		secretRefs[k] = ref
	}
	for k, v := range finalEnv {
		if strings.HasPrefix(v, "vault:") {
			secretRefs[k] = strings.TrimPrefix(v, "vault:")
			delete(finalEnv, k) // Remove placeholder so raw vault: URI is never passed to container
		}
	}

	// Safe diagnostics (keys and counts only - NEVER plaintext secret values)
	envKeyList := make([]string, 0, len(finalEnv))
	for k := range finalEnv {
		envKeyList = append(envKeyList, k)
	}
	secretKeyList := make([]string, 0, len(secretRefs))
	for k := range secretRefs {
		secretKeyList = append(secretKeyList, k)
	}
	d.logger.Info("environment_handoff_received",
		"normal_env_count", len(finalEnv),
		"normal_env_keys", envKeyList,
		"secret_ref_count", len(secretRefs),
		"secret_ref_keys", secretKeyList,
	)

	// Resolve Vault secrets (fail-closed if secrets required but client unconfigured or project_id missing)
	if len(secretRefs) > 0 {
		if strings.TrimSpace(projectID) == "" {
			return "", fmt.Errorf("cannot resolve %d secret reference(s): project_id is required but missing from deployment envelope", len(secretRefs))
		}
		if d.vaultClient == nil {
			return "", fmt.Errorf("cannot resolve %d secret reference(s): vault client is not configured on agent", len(secretRefs))
		}
		for envVar, ref := range secretRefs {
			val, err := d.resolveSecret(ctx, envVar, ref)
			if err != nil {
				return "", fmt.Errorf("failed to resolve secret for %s (%s): %w", envVar, ref, err)
			}
			finalEnv[envVar] = val
		}
	}

	finalKeyList := make([]string, 0, len(finalEnv))
	for k := range finalEnv {
		finalKeyList = append(finalKeyList, k)
	}
	d.logger.Info("environment_resolution_completed",
		"total_env_count", len(finalEnv),
		"total_env_keys", finalKeyList,
	)

	if d.rt == nil {
		return "", fmt.Errorf("container runtime is not configured")
	}

	// 2. Pull container image before creation
	d.logger.Info("docker_image_pulling", "image", imageToPull)
	d.emitStageLog(appID, instanceID, "", "image_pull", logs.SeverityInfo, fmt.Sprintf("Pulling container image %s", imageToPull), map[string]interface{}{
		"image": imageToPull,
	})
	authStr := d.resolveGHCRAuth(ctx)
	if authStr != "" {
		d.logger.Info("registry_auth_resolved", "registry", "ghcr.io")
	} else {
		d.logger.Warn("registry_auth_unresolved", "registry", "ghcr.io")
	}
	if err := d.rt.PullImageWithAuth(ctx, imageToPull, authStr); err != nil {
		d.logger.Error("docker_image_pull_failed", "image", imageToPull, "error", err)
		d.emitStageLog(appID, instanceID, "", "image_pull", logs.SeverityError, fmt.Sprintf("Failed to pull image %s: %v", imageToPull, err), map[string]interface{}{
			"image": imageToPull,
			"error": err.Error(),
		})
		return "", &ReadinessError{
			Stage:   "image_pull",
			Message: fmt.Sprintf("failed to pull docker image %s: %v", imageToPull, err),
			Err:     err,
		}
	}
	d.logger.Info("docker_image_pulled", "image", imageToPull)
	d.emitStageLog(appID, instanceID, "", "image_pull", logs.SeverityInfo, fmt.Sprintf("Pulled container image %s successfully", imageToPull), map[string]interface{}{
		"image": imageToPull,
	})

	// 3. Prepare container config
	containerName := fmt.Sprintf("pc-app-%s-%s", appID, instanceID)
	if instanceID == "" {
		containerName = fmt.Sprintf("pc-app-%s", appID)
	}

	portsMap := make(map[string]string)

	parsePortInt := func(v interface{}) int {
		if v == nil {
			return 0
		}
		switch val := v.(type) {
		case int:
			return val
		case int32:
			return int(val)
		case int64:
			return int(val)
		case float64:
			return int(val)
		case float32:
			return int(val)
		case json.Number:
			if n, err := val.Int64(); err == nil {
				return int(n)
			}
		case string:
			clean := strings.TrimSpace(val)
			clean = strings.Split(clean, "/")[0]
			if n, err := strconv.Atoi(clean); err == nil {
				return n
			}
		}
		return 0
	}

	if payload.Ports != nil {
		switch pVal := payload.Ports.(type) {
		case map[string]string:
			for k := range pVal {
				cleanK := strings.TrimSpace(k)
				if !strings.Contains(cleanK, "/") {
					cleanK = fmt.Sprintf("%s/tcp", cleanK)
				}
				portsMap[cleanK] = ""
			}
		case map[string]interface{}:
			for k := range pVal {
				cleanK := strings.TrimSpace(k)
				if !strings.Contains(cleanK, "/") {
					cleanK = fmt.Sprintf("%s/tcp", cleanK)
				}
				portsMap[cleanK] = ""
			}
		case []interface{}:
			for _, item := range pVal {
				if n := parsePortInt(item); n > 0 {
					portsMap[fmt.Sprintf("%d/tcp", n)] = ""
				}
			}
		case []string:
			for _, item := range pVal {
				if n := parsePortInt(item); n > 0 {
					portsMap[fmt.Sprintf("%d/tcp", n)] = ""
				}
			}
		}
	}

	if pNum := parsePortInt(payload.Port); pNum > 0 {
		portsMap[fmt.Sprintf("%d/tcp", pNum)] = ""
	}

	// Requirement 1: Application container port 8000 must be exposed as tcp/8000
	if len(portsMap) == 0 {
		portsMap["8000/tcp"] = ""
	}

	// Requirement 2 & 4: All host bindings MUST request dynamic ephemeral host port ("")
	for k := range portsMap {
		portsMap[k] = ""
	}

	var targetNetworkMode string
	var targetNetworkAliases []string
	if environmentID != "" {
		if d.netMgr != nil {
			if _, netErr := d.netMgr.EnsureEnvironmentNetwork(ctx, environmentID); netErr != nil {
				return "", fmt.Errorf("failed ensuring tenant network pc-net-%s before container creation: %w", environmentID, netErr)
			}
		}
		targetNetworkMode = fmt.Sprintf("pc-net-%s", environmentID)
		targetNetworkAliases = network.FormatApplicationAliases(appID, instanceID)
	}

	var binds []string
	if len(payload.Binds) > 0 {
		binds = append(binds, payload.Binds...)
	}
	for _, v := range payload.Volumes {
		if v.HostPath != "" && v.MountPath != "" {
			mode := "rw"
			if v.ReadOnly {
				mode = "ro"
			}
			binds = append(binds, fmt.Sprintf("%s:%s:%s", v.HostPath, v.MountPath, mode))
		}
	}

	depLabel := strings.TrimSpace(payload.DeploymentID)
	if depLabel == "" {
		depLabel = instanceID
	}

	cfg := &runtime.ContainerConfig{
		Name:           containerName,
		Image:          imageToRun,
		ImageDigest:    payload.ImageDigest,
		Command:        payload.Command,
		Env:            finalEnv,
		Labels: map[string]string{
			"primecloud.resource_id":   appID,
			"primecloud.resource_type": "application",
			"primecloud.deployment_id": depLabel,
		},
		Ports:          portsMap,
		Binds:          binds,
		HealthCheckCmd: payload.HealthCheckCmd,
		ProjectID:      projectID,
		EnvironmentID:  environmentID,
		ApplicationID:  appID,
		InstanceID:     instanceID,
		WorkloadType:   runtime.WorkloadTypeApplication,
		NetworkMode:    targetNetworkMode,
		NetworkAliases: targetNetworkAliases,
	}

	limits := parseResourceLimits(payload.Limits, payload.CPULimit, payload.MemoryLimit)

	profile := runtime.DefaultHardenedProfile()

	// 4. Create Container
	containerID, err := d.rt.CreateContainer(ctx, cfg, limits, profile)
	if err != nil {
		d.emitStageLog(appID, instanceID, "", "container_start", logs.SeverityError, fmt.Sprintf("Failed to create container %s: %v", containerName, err), map[string]interface{}{
			"error": err.Error(),
		})
		return "", &ReadinessError{
			Stage:   "container_start",
			Message: fmt.Sprintf("failed to create application container: %v", err),
			Err:     err,
		}
	}

	// 4. Start Container
	if err := d.rt.StartContainer(ctx, containerID); err != nil {
		if d.logHarvester != nil {
			_ = d.logHarvester.FlushContainerNow(ctx, containerID, appID, instanceID, logs.ResourceTypeApplication)
		}
		_ = d.rt.RemoveContainer(ctx, containerID, true)
		d.emitStageLog(appID, instanceID, containerID, "container_start", logs.SeverityError, fmt.Sprintf("Failed to start container %s: %v", containerID, err), map[string]interface{}{
			"error": err.Error(),
		})
		return "", &ReadinessError{
			Stage:       "container_start",
			ContainerID: containerID,
			Message:     fmt.Sprintf("failed to start application container: %v", err),
			Err:         err,
		}
	}
	d.emitStageLog(appID, instanceID, containerID, "container_start", logs.SeverityInfo, fmt.Sprintf("Container %s started; waiting for readiness", containerID), nil)

	// 5. Health check poll
	waitTimeout := 60 * time.Second
	if payload.HealthTimeoutSec > 0 {
		waitTimeout = time.Duration(payload.HealthTimeoutSec) * time.Second
	}

	d.emitStageLog(appID, instanceID, containerID, "readiness", logs.SeverityInfo, fmt.Sprintf("Running readiness checks (timeout=%ds)", int(waitTimeout.Seconds())), nil)
	if err := WaitForContainerReady(ctx, d.rt, containerID, waitTimeout); err != nil {
		d.logger.Warn("application_healthcheck_failed", "container_id", containerID, "error", err)
		d.emitStageLog(appID, instanceID, containerID, "readiness", logs.SeverityError, fmt.Sprintf("Container failed readiness check: %v", err), map[string]interface{}{
			"error": err.Error(),
		})
		// Flush startup crash logs to Control Plane BEFORE removing the orphaned health-failed container
		if d.logHarvester != nil {
			_ = d.logHarvester.FlushContainerNow(ctx, containerID, appID, instanceID, logs.ResourceTypeApplication)
		}
		// Clean up orphaned health-failed container consistently
		_ = d.rt.RemoveContainer(ctx, containerID, true)
		return containerID, fmt.Errorf("container started but failed health check: %w", err)
	}
	d.emitStageLog(appID, instanceID, containerID, "readiness", logs.SeverityInfo, fmt.Sprintf("Container %s passed readiness check", containerID), nil)

	// 6. Network configuration log
	// Container was attached directly to pc-net-<environmentID> at creation time with 0 bridge exposure.
	if environmentID != "" {
		d.logger.Info("application_deployed_isolated",
			"app_id", appID,
			"instance_id", instanceID,
			"environment_id", environmentID,
			"container_id", containerID,
			"network", targetNetworkMode,
			"aliases", targetNetworkAliases,
		)
	}

	d.logger.Info("application_deploy_succeeded", "container_id", containerID)
	return containerID, nil
}

func (d *Deployer) resolveSecret(ctx context.Context, envVar, ref string) (string, error) {
	// Strip optional "vault:" scheme prefix
	cleanRef := strings.TrimPrefix(ref, "vault:")

	var path, key string
	if strings.Contains(cleanRef, "#") {
		parts := strings.SplitN(cleanRef, "#", 2)
		path = parts[0]
		key = parts[1]
	} else {
		path = cleanRef
		if envVar == "DATABASE_URL" || envVar == "REDIS_URL" {
			key = "url"
		} else {
			key = envVar
		}
	}

	if key == "" {
		if envVar == "DATABASE_URL" || envVar == "REDIS_URL" {
			key = "url"
		} else {
			key = envVar
		}
	}

	if path == "" {
		return "", fmt.Errorf("secret reference path is empty for variable %s", envVar)
	}

	data, err := d.readSecretWithFallback(ctx, path)
	if err != nil {
		return "", fmt.Errorf("vault read error at %s: %w", path, err)
	}
	if data == nil {
		return "", fmt.Errorf("secret not found in vault at %s", path)
	}

	// HashiCorp Vault KV v2 wraps secret data under "data"
	if nested, ok := data["data"].(map[string]interface{}); ok {
		data = nested
	}

	val, exists := data[key]
	if !exists {
		// Synthesize URL if "url" was requested (or envVar is DATABASE_URL/REDIS_URL) and component fields exist
		if key == "url" || envVar == "DATABASE_URL" || envVar == "REDIS_URL" {
			if synthURL, ok := synthesizeURL(data, path); ok {
				return synthURL, nil
			}
		}
		if key == "password" {
			if tok, ok := data["auth_token"]; ok {
				return fmt.Sprintf("%v", tok), nil
			}
		}
		if key == "auth_token" {
			if pass, ok := data["password"]; ok {
				return fmt.Sprintf("%v", pass), nil
			}
		}
		return "", fmt.Errorf("key %s not found in vault secret at %s", key, path)
	}

	return fmt.Sprintf("%v", val), nil
}

func (d *Deployer) readSecretWithFallback(ctx context.Context, path string) (map[string]interface{}, error) {
	if strings.Contains(path, "tenants//") || strings.Contains(path, "/tenants//") {
		return nil, fmt.Errorf("invalid tenant vault path with empty tenant ID: %s", path)
	}
	pathsToTry := []string{path}

	// Cross-mount variations
	if strings.Contains(path, "/keyvalue/") {
		pathsToTry = append(pathsToTry, strings.Replace(path, "/keyvalue/", "/redis/", 1))
	}
	if strings.Contains(path, "/redis/") {
		pathsToTry = append(pathsToTry, strings.Replace(path, "/redis/", "/keyvalue/", 1))
	}

	if strings.HasPrefix(path, "secret/data/") {
		// Preserve KV v2 API semantics when resolving across secret/ and primecloud/ mounts
		// 1. primecloud/data/primecloud/... (if saved with subpath "primecloud/tenants/...")
		pathsToTry = append(pathsToTry, strings.Replace(path, "secret/data/", "primecloud/data/", 1))
		// 2. primecloud/data/... (if saved with subpath "tenants/...")
		if strings.HasPrefix(path, "secret/data/primecloud/") {
			pathsToTry = append(pathsToTry, strings.Replace(path, "secret/data/primecloud/", "primecloud/data/", 1))
		}
	} else if strings.HasPrefix(path, "secret/") {
		pathsToTry = append(pathsToTry, strings.Replace(path, "secret/", "secret/data/", 1))
		pathsToTry = append(pathsToTry, strings.Replace(path, "secret/", "primecloud/data/", 1))
	} else if strings.HasPrefix(path, "primecloud/data/") {
		pathsToTry = append(pathsToTry, strings.Replace(path, "primecloud/data/", "secret/data/", 1))
		pathsToTry = append(pathsToTry, strings.Replace(path, "primecloud/data/", "secret/data/primecloud/", 1))
	} else if strings.HasPrefix(path, "primecloud/tenants/") {
		pathsToTry = append(pathsToTry, "secret/data/"+path)
		pathsToTry = append(pathsToTry, "primecloud/data/"+strings.TrimPrefix(path, "primecloud/"))
	}

	// Legacy driver paths fallback (only if NOT an explicit tenant path)
	if !strings.Contains(path, "/tenants/") {
		parts := strings.Split(path, "/")
		if len(parts) >= 2 {
			resID := parts[len(parts)-1]
			resType := parts[len(parts)-2]
			if resType == "postgres" {
				pathsToTry = append(pathsToTry, fmt.Sprintf("primecloud/resources/postgres/%s", resID))
			} else if resType == "keyvalue" || resType == "redis" || resType == "valkey" {
				pathsToTry = append(pathsToTry, fmt.Sprintf("primecloud/resources/valkey/%s", resID))
			} else if resType == "mysql" {
				pathsToTry = append(pathsToTry, fmt.Sprintf("primecloud/resources/mysql/%s", resID))
			} else if resType == "mongodb" || resType == "mongo" {
				pathsToTry = append(pathsToTry, fmt.Sprintf("primecloud/resources/mongodb/%s", resID))
			}
		}
	}

	for _, p := range pathsToTry {
		data, err := d.vaultClient.ReadSecret(ctx, p)
		if err == nil && data != nil && len(data) > 0 {
			return data, nil
		}
	}

	return d.vaultClient.ReadSecret(ctx, path)
}

func synthesizeURL(data map[string]interface{}, path string) (string, bool) {
	lowerPath := strings.ToLower(path)
	if strings.Contains(lowerPath, "mongodb") || strings.Contains(lowerPath, "mongo") {
		if db, ok := data["database"]; ok {
			u, _ := data["username"].(string)
			p, _ := data["password"].(string)
			host, _ := data["host"].(string)
			if host == "" {
				host = "localhost"
			}
			rs, _ := data["replica_set"].(string)
			if rs == "" {
				rs = "rs0"
			}
			return fmt.Sprintf("mongodb://%s:%s@%s:27017/%v?authSource=%v&replicaSet=%s", u, p, host, db, db, rs), true
		}
	}
	if strings.Contains(lowerPath, "mysql") {
		if db, ok := data["database"]; ok {
			u, _ := data["username"].(string)
			p, _ := data["password"].(string)
			host, _ := data["host"].(string)
			if host == "" {
				host = "localhost"
			}
			return fmt.Sprintf("mysql://%s:%s@%s:3306/%v", u, p, host, db), true
		}
	}
	// 1. PostgreSQL check
	if db, ok := data["database"]; ok {
		u := "postgres"
		if userVal, ok := data["username"]; ok && userVal != "" {
			u = fmt.Sprintf("%v", userVal)
		}
		p := ""
		if passVal, ok := data["password"]; ok {
			p = fmt.Sprintf("%v", passVal)
		}
		host := "localhost"
		if hostVal, ok := data["host"]; ok && hostVal != "" {
			host = fmt.Sprintf("%v", hostVal)
		}
		port := 5432
		if portVal, ok := data["port"]; ok {
			switch pv := portVal.(type) {
			case int:
				port = pv
			case float64:
				port = int(pv)
			default:
				fmt.Sscanf(fmt.Sprintf("%v", portVal), "%d", &port)
			}
		}
		return fmt.Sprintf("postgresql://%s:%s@%s:%d/%v", u, p, host, port, db), true
	}

	// 2. Redis / Valkey check
	tok := ""
	if tokVal, ok := data["auth_token"]; ok {
		tok = fmt.Sprintf("%v", tokVal)
	} else if passVal, ok := data["password"]; ok {
		tok = fmt.Sprintf("%v", passVal)
	}

	if tok != "" || strings.Contains(path, "redis") || strings.Contains(path, "keyvalue") || strings.Contains(path, "valkey") {
		host := "localhost"
		if hostVal, ok := data["host"]; ok && hostVal != "" {
			host = fmt.Sprintf("%v", hostVal)
		}
		port := 6379
		if portVal, ok := data["port"]; ok {
			switch pv := portVal.(type) {
			case int:
				port = pv
			case float64:
				port = int(pv)
			default:
				fmt.Sscanf(fmt.Sprintf("%v", portVal), "%d", &port)
			}
		}
		return fmt.Sprintf("redis://default:%s@%s:%d", tok, host, port), true
	}

	return "", false
}

func (d *Deployer) resolveGHCRAuth(ctx context.Context) string {
	// 1. Check environment variables, node credentials, or docker config
	if auth := runtime.GetGHCRAuth(); auth != "" {
		return auth
	}

	// 2. Fallback to HashiCorp Vault KV v2 (primecloud/data/github/ghcr) with legacy fallback
	if d.vaultClient != nil {
		data, err := d.vaultClient.ReadSecret(ctx, "primecloud/data/github/ghcr")
		if err != nil || data == nil {
			data, err = d.vaultClient.ReadSecret(ctx, "primecloud/github/ghcr")
		}
		if err == nil && data != nil {
			u, _ := data["username"].(string)
			p, _ := data["token"].(string)
			if p == "" {
				p, _ = data["password"].(string)
			}
			if p != "" {
				return runtime.EncodeGHCRAuth(u, p)
			}
		}
	}
	return ""
}
