// Package runtime provides the ContainerRuntime interface and Docker engine abstraction with hardened isolation profiles.
package runtime

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/docker/docker/api/types"
	"github.com/docker/docker/api/types/container"
	"github.com/docker/docker/api/types/filters"
	"github.com/docker/docker/api/types/image"
	dockerNetwork "github.com/docker/docker/api/types/network"
	"github.com/docker/docker/api/types/registry"
	"github.com/docker/docker/client"
	"github.com/docker/docker/pkg/stdcopy"
	"github.com/docker/go-connections/nat"
)

// StreamingContainerRuntime extends ContainerRuntime with streaming execution capabilities.
type StreamingContainerRuntime interface {
	ExecContainerStream(ctx context.Context, containerID string, cmd []string, env []string, stdin io.Reader, stdout io.Writer, stderr io.Writer) (exitCode int, err error)
}

// ContainerEventsSubscriber is an optional interface implemented by runtimes that support
// real-time container lifecycle event subscriptions.
type ContainerEventsSubscriber interface {
	SubscribeContainerEvents(ctx context.Context) (<-chan ContainerEvent, <-chan error)
}

// ContainerRuntime specifies the abstraction contract for container lifecycle on compute nodes.
type ContainerRuntime interface {
	PullImage(ctx context.Context, imageRef string) error
	PullImageWithAuth(ctx context.Context, imageRef string, authBase64 string) error
	CreateContainer(ctx context.Context, cfg *ContainerConfig, limits *ResourceLimits, profile *HardenedIsolationProfile) (string, error)
	StartContainer(ctx context.Context, containerID string) error
	StopContainer(ctx context.Context, containerID string, timeoutSec *int) error
	RemoveContainer(ctx context.Context, containerID string, force bool) error
	InspectContainer(ctx context.Context, containerID string) (*ContainerInspect, error)
	ListContainers(ctx context.Context, all bool) ([]ContainerSummary, error)
	GetContainerLogs(ctx context.Context, containerID string) (io.ReadCloser, error)
	GetContainerStats(ctx context.Context, containerID string) (io.ReadCloser, error)
	ExecContainer(ctx context.Context, containerID string, cmd []string, env []string, stdin io.Reader) (stdout []byte, stderr []byte, exitCode int, err error)
	Ping(ctx context.Context) error
	Close() error
}

// DockerRuntime implements ContainerRuntime backed by the official Docker Engine API.
type DockerRuntime struct {
	cli *client.Client
}

// NewDockerRuntime initializes a connection to the Docker daemon.
func NewDockerRuntime() (*DockerRuntime, error) {
	cli, err := client.NewClientWithOpts(client.FromEnv, client.WithAPIVersionNegotiation())
	if err != nil {
		return nil, fmt.Errorf("failed to create docker client: %w", err)
	}
	return &DockerRuntime{cli: cli}, nil
}

// Close releases the Docker client connections.
func (d *DockerRuntime) Close() error {
	return d.cli.Close()
}

// Client returns the underlying Docker API client.
func (d *DockerRuntime) Client() *client.Client {
	if d == nil {
		return nil
	}
	return d.cli
}

// Ping verifies connectivity to the Docker daemon.
func (d *DockerRuntime) Ping(ctx context.Context) error {
	_, err := d.cli.Ping(ctx)
	return err
}

// EncodeGHCRAuth formats registry credentials into standard base64url AuthConfig header.
func EncodeGHCRAuth(username, password string) string {
	if password == "" {
		return ""
	}
	if username == "" {
		username = "x-access-token"
	}
	authData, err := registry.EncodeAuthConfig(registry.AuthConfig{
		ServerAddress: "ghcr.io",
		Username:      username,
		Password:      password,
	})
	if err == nil {
		return authData
	}
	return ""
}

// GetGHCRAuth resolves GitHub Container Registry credentials from environment, dedicated GHCR credential files, or docker config.
// IMPORTANT: /etc/primecloud/credentials/github_artifact_token is EXCLUSIVELY an installation token for
// the PrimeTech-Nexus/primecloud-agent repository (contents:read) and MUST NOT be used for GHCR container registry pulls.
func GetGHCRAuth() string {
	u := os.Getenv("GHCR_USERNAME")
	if u == "" {
		u = os.Getenv("PRIMECLOUD_GHCR_USERNAME")
	}
	p := os.Getenv("GHCR_TOKEN")
	if p == "" {
		p = os.Getenv("PRIMECLOUD_GHCR_TOKEN")
	}
	if p == "" {
		p = os.Getenv("GITHUB_TOKEN")
	}

	// 1. If username and token are in environment, encode and return
	if p != "" {
		return EncodeGHCRAuth(u, p)
	}

	// 2. Check dedicated GHCR credentials JSON file (/etc/primecloud/credentials/ghcr_auth.json)
	if data, err := os.ReadFile("/etc/primecloud/credentials/ghcr_auth.json"); err == nil {
		var cred struct {
			Username string `json:"username"`
			Token    string `json:"token"`
			Password string `json:"password"`
		}
		if err := json.Unmarshal(data, &cred); err == nil {
			tok := cred.Token
			if tok == "" {
				tok = cred.Password
			}
			if tok != "" {
				user := cred.Username
				if user == "" {
					user = u
				}
				return EncodeGHCRAuth(user, tok)
			}
		}
	}

	// 3. Check dedicated GHCR token file (/etc/primecloud/credentials/ghcr_token)
	if tokenBytes, err := os.ReadFile("/etc/primecloud/credentials/ghcr_token"); err == nil {
		tok := strings.TrimSpace(string(tokenBytes))
		if tok != "" {
			return EncodeGHCRAuth(u, tok)
		}
	}

	// 4. Check host ~/.docker/config.json or /root/.docker/config.json
	dockerConfigPath := "/root/.docker/config.json"
	if home, err := os.UserHomeDir(); err == nil {
		userConfig := filepath.Join(home, ".docker", "config.json")
		if _, err := os.Stat(userConfig); err == nil {
			dockerConfigPath = userConfig
		}
	}
	if data, err := os.ReadFile(dockerConfigPath); err == nil {
		var cfg struct {
			Auths map[string]struct {
				Auth string `json:"auth"`
			} `json:"auths"`
		}
		if err := json.Unmarshal(data, &cfg); err == nil {
			if a, ok := cfg.Auths["ghcr.io"]; ok && a.Auth != "" {
				return a.Auth
			}
			if a, ok := cfg.Auths["https://ghcr.io"]; ok && a.Auth != "" {
				return a.Auth
			}
		}
	}

	return ""
}

// dockerPullStreamEvent represents a single JSON frame in Docker's ImagePull HTTP response stream.
type dockerPullStreamEvent struct {
	Status      string `json:"status"`
	Error       string `json:"error"`
	ErrorDetail struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"errorDetail"`
}

// ParseDockerPullStream decodes Docker ImagePull JSON stream frames and returns an explicit
// IMAGE_PULL_FAILED error if any frame contains an error or errorDetail.message.
func ParseDockerPullStream(r io.Reader) error {
	if r == nil {
		return nil
	}
	dec := json.NewDecoder(r)
	for {
		var ev dockerPullStreamEvent
		if err := dec.Decode(&ev); err != nil {
			if err == io.EOF {
				return nil
			}
			return fmt.Errorf("IMAGE_PULL_FAILED: failed decoding docker pull stream: %w", err)
		}
		errMsg := strings.TrimSpace(ev.ErrorDetail.Message)
		if errMsg == "" {
			errMsg = strings.TrimSpace(ev.Error)
		}
		if errMsg != "" {
			lower := strings.ToLower(errMsg)
			switch {
			case strings.Contains(lower, "unauthorized") || strings.Contains(lower, "denied") || strings.Contains(lower, "authentication required") || strings.Contains(lower, "401") || strings.Contains(lower, "403"):
				return fmt.Errorf("IMAGE_PULL_FAILED (registry authentication error): %s", errMsg)
			case strings.Contains(lower, "manifest unknown") || strings.Contains(lower, "not found") || strings.Contains(lower, "name unknown") || strings.Contains(lower, "404"):
				return fmt.Errorf("IMAGE_PULL_FAILED (manifest not found): %s", errMsg)
			default:
				return fmt.Errorf("IMAGE_PULL_FAILED: %s", errMsg)
			}
		}
	}
}

// isTransientPullError returns true for transient network / registry 5xx errors eligible for 1 retry.
func isTransientPullError(err error) bool {
	if err == nil {
		return false
	}
	lower := strings.ToLower(err.Error())
	// Never retry permanent auth or manifest-not-found errors
	if strings.Contains(lower, "authentication error") || strings.Contains(lower, "manifest not found") ||
		strings.Contains(lower, "unauthorized") || strings.Contains(lower, "denied") ||
		strings.Contains(lower, "manifest unknown") {
		return false
	}
	transientPatterns := []string{
		"timeout", "timed out", "connection reset", "connection refused",
		"unexpected eof", "eof", "temporary failure", "tls handshake",
		"500", "502", "503", "504", "bad gateway", "service unavailable",
		"gateway timeout", "internal server error", "i/o timeout",
		"context canceled", "code = canceled", "failed to copy",
	}
	for _, pat := range transientPatterns {
		if strings.Contains(lower, pat) {
			return true
		}
	}
	return false
}

// PullImage pulls an image from the container registry (e.g. by tag or digest).
func (d *DockerRuntime) PullImage(ctx context.Context, imageRef string) error {
	authStr := GetGHCRAuth()
	return d.PullImageWithAuth(ctx, imageRef, authStr)
}

// PullImageWithAuth pulls an image using base64-encoded registry authentication, parses
// Docker's JSON response stream for embedded errors, retries transient GHCR network/5xx
// failures up to 3 times with exponential backoff (2s, 5s, 10s), and verifies local image
// presence via ImageInspectWithRaw.
func (d *DockerRuntime) PullImageWithAuth(ctx context.Context, imageRef string, authBase64 string) error {
	pullOpts := image.PullOptions{}
	if authBase64 != "" {
		pullOpts.RegistryAuth = authBase64
	}

	attemptPull := func() error {
		reader, err := d.cli.ImagePull(ctx, imageRef, pullOpts)
		if err != nil {
			return fmt.Errorf("IMAGE_PULL_FAILED: failed to pull image %s: %w", imageRef, err)
		}
		defer reader.Close()
		if err := ParseDockerPullStream(reader); err != nil {
			return fmt.Errorf("failed to pull image %s: %w", imageRef, err)
		}
		return nil
	}

	retryBackoffs := []time.Duration{2 * time.Second, 5 * time.Second, 10 * time.Second}
	err := attemptPull()
	for _, delay := range retryBackoffs {
		if err == nil || !isTransientPullError(err) || ctx.Err() != nil {
			break
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("IMAGE_PULL_FAILED: context cancelled before retry for %s: %w", imageRef, ctx.Err())
		case <-time.After(delay):
		}
		err = attemptPull()
	}
	if err != nil {
		return err
	}

	// Verify the pulled image actually exists locally before proceeding to container creation
	if _, _, inspectErr := d.cli.ImageInspectWithRaw(ctx, imageRef); inspectErr != nil {
		return fmt.Errorf("IMAGE_PULL_FAILED: image %s not present locally after pull verification: %w", imageRef, inspectErr)
	}
	return nil
}

// BuildEnvSlice converts an environment map into Docker's KEY=VALUE string slice.
func BuildEnvSlice(env map[string]string) []string {
	if len(env) == 0 {
		return []string{}
	}
	envSlice := make([]string, 0, len(env))
	for k, v := range env {
		envSlice = append(envSlice, fmt.Sprintf("%s=%s", k, v))
	}
	return envSlice
}

// BuildPortConfigForWorkload generates Docker ExposedPorts and HostConfig.PortBindings,
// taking into account the WorkloadType.
// For APPLICATION workloads (or empty workload type):
//   - Guarantees container port 8000/tcp (and any specified application ports) have dynamic host port bindings.
//
// For MANAGED_POSTGRES workloads:
//   - Container port 5432/tcp is exposed internally in Docker.
//   - Dynamic host port bindings are NOT created unless an explicit host port is requested.
//   - Port 8000/tcp is NEVER exposed or bound.
//
// For MANAGED_VALKEY workloads:
//   - Container port 6379/tcp is exposed internally in Docker.
//   - Dynamic host port bindings are NOT created unless an explicit host port is requested.
//   - Port 8000/tcp is NEVER exposed or bound.
func BuildPortConfigForWorkload(workloadType WorkloadType, ports map[string]string) (nat.PortSet, nat.PortMap, error) {
	exposedPorts := nat.PortSet{}
	portBindings := nat.PortMap{}

	switch workloadType {
	case WorkloadTypeManagedPostgres:
		defaultPGPort := nat.Port("5432/tcp")
		exposedPorts[defaultPGPort] = struct{}{}
		for cPort, hPort := range ports {
			portNum := cPort
			proto := "tcp"
			if parts := strings.Split(cPort, "/"); len(parts) == 2 {
				portNum = parts[0]
				proto = parts[1]
			}
			natPort, err := nat.NewPort(proto, portNum)
			if err != nil {
				return nil, nil, fmt.Errorf("invalid managed postgres port specification %s: %w", cPort, err)
			}
			exposedPorts[natPort] = struct{}{}
			if hPort != "" {
				portBindings[natPort] = []nat.PortBinding{
					{
						HostIP:   "0.0.0.0",
						HostPort: hPort,
					},
				}
			}
		}
		return exposedPorts, portBindings, nil

	case WorkloadTypeManagedValkey:
		defaultVKPort := nat.Port("6379/tcp")
		exposedPorts[defaultVKPort] = struct{}{}
		for cPort, hPort := range ports {
			portNum := cPort
			proto := "tcp"
			if parts := strings.Split(cPort, "/"); len(parts) == 2 {
				portNum = parts[0]
				proto = parts[1]
			}
			natPort, err := nat.NewPort(proto, portNum)
			if err != nil {
				return nil, nil, fmt.Errorf("invalid managed valkey port specification %s: %w", cPort, err)
			}
			exposedPorts[natPort] = struct{}{}
			if hPort != "" {
				portBindings[natPort] = []nat.PortBinding{
					{
						HostIP:   "0.0.0.0",
						HostPort: hPort,
					},
				}
			}
		}
		return exposedPorts, portBindings, nil

	default: // WorkloadTypeApplication or unspecified
		effectivePorts := make(map[string]string)
		for k, v := range ports {
			effectivePorts[k] = v
		}
		if len(effectivePorts) == 0 {
			effectivePorts["8000/tcp"] = ""
		}

		for cPort := range effectivePorts {
			portNum := cPort
			proto := "tcp"
			if parts := strings.Split(cPort, "/"); len(parts) == 2 {
				portNum = parts[0]
				proto = parts[1]
			}
			if portNum == "" {
				portNum = "8000"
			}
			if proto == "" {
				proto = "tcp"
			}

			natPort, err := nat.NewPort(proto, portNum)
			if err != nil {
				return nil, nil, fmt.Errorf("invalid port specification %s: %w", cPort, err)
			}

			exposedPorts[natPort] = struct{}{}
			portBindings[natPort] = []nat.PortBinding{
				{
					HostIP:   "127.0.0.1",
					HostPort: "", // Explicitly empty: Docker dynamically allocates an ephemeral host port
				},
			}
		}

		// Guarantee at least 8000/tcp is present for application workloads
		defaultPort := nat.Port("8000/tcp")
		if _, ok := exposedPorts[defaultPort]; !ok && len(exposedPorts) == 0 {
			exposedPorts[defaultPort] = struct{}{}
			portBindings[defaultPort] = []nat.PortBinding{
				{
					HostIP:   "127.0.0.1",
					HostPort: "",
				},
			}
		}

		return exposedPorts, portBindings, nil
	}
}

// BuildPortConfig maintains backward compatibility for callers expecting application-style port config.
func BuildPortConfig(ports map[string]string) (nat.PortSet, nat.PortMap, error) {
	return BuildPortConfigForWorkload(WorkloadTypeApplication, ports)
}

// DefaultLogConfig returns mandatory log rotation settings (50m max-size, 3 max-files)
// to prevent multi-tenant runaway error loops from exhausting host disk space.
func DefaultLogConfig() container.LogConfig {
	return container.LogConfig{
		Type: "json-file",
		Config: map[string]string{
			"max-size": "50m",
			"max-file": "3",
		},
	}
}

// DefaultStorageOpt returns storage quota options (10G max overlay storage)
// to prevent container write exhaustion on the host filesystem.
func DefaultStorageOpt() map[string]string {
	return map[string]string{
		"size": "10G",
	}
}

// CreateContainer creates a container applying mandatory labels, isolation profile, and resource limits.
func (d *DockerRuntime) CreateContainer(
	ctx context.Context,
	cfg *ContainerConfig,
	limits *ResourceLimits,
	profile *HardenedIsolationProfile,
) (string, error) {
	if cfg == nil {
		return "", fmt.Errorf("container config cannot be nil")
	}
	if limits == nil {
		limits = DefaultResourceLimits()
	}
	if profile == nil {
		profile = DefaultHardenedProfile()
	}

	cfg.EnsureMandatoryLabels()

	// 1. Convert environment variables
	envSlice := BuildEnvSlice(cfg.Env)

	// 2. Port mappings using WorkloadType-aware configuration
	exposedPorts, portBindings, err := BuildPortConfigForWorkload(cfg.WorkloadType, cfg.Ports)
	if err != nil {
		return "", fmt.Errorf("failed to configure port bindings: %w", err)
	}
	// Enforce 127.0.0.1 binding immutability for application workloads
	if cfg.WorkloadType == WorkloadTypeApplication {
		for portKey, bindings := range portBindings {
			for i := range bindings {
				bindings[i].HostIP = "127.0.0.1"
			}
			portBindings[portKey] = bindings
		}
	} else if cfg.HostIP != "" {
		for portKey, bindings := range portBindings {
			for i := range bindings {
				bindings[i].HostIP = cfg.HostIP
			}
			portBindings[portKey] = bindings
		}
	}

	dockerConfig := &container.Config{
		Image:        cfg.Image,
		Cmd:          cfg.Command,
		Env:          envSlice,
		Labels:       cfg.Labels,
		ExposedPorts: exposedPorts,
	}

	if len(cfg.HealthCheckCmd) > 0 {
		interval := cfg.HealthInterval
		if interval == 0 {
			interval = 5 * time.Second
		}
		timeout := cfg.HealthTimeout
		if timeout == 0 {
			timeout = 3 * time.Second
		}
		retries := cfg.HealthRetries
		if retries == 0 {
			retries = 3
		}
		dockerConfig.Healthcheck = &container.HealthConfig{
			Test:     cfg.HealthCheckCmd,
			Interval: interval,
			Timeout:  timeout,
			Retries:  retries,
		}
	}

	profile.ApplyToContainerConfig(dockerConfig)

	hostConfig := &container.HostConfig{
		Binds:        cfg.Binds,
		PortBindings: portBindings,
		LogConfig:    DefaultLogConfig(),
		StorageOpt:   DefaultStorageOpt(),
	}
	var networkingConfig *dockerNetwork.NetworkingConfig
	if cfg.NetworkMode != "" {
		hostConfig.NetworkMode = container.NetworkMode(cfg.NetworkMode)
		networkingConfig = &dockerNetwork.NetworkingConfig{
			EndpointsConfig: map[string]*dockerNetwork.EndpointSettings{
				cfg.NetworkMode: {
					Aliases: cfg.NetworkAliases,
				},
			},
		}
	}

	limits.ApplyToHostConfig(hostConfig)

	if err := profile.ApplyToHostConfig(hostConfig); err != nil {
		return "", fmt.Errorf("failed to apply security isolation profile: %w", err)
	}

	resp, err := d.cli.ContainerCreate(ctx, dockerConfig, hostConfig, networkingConfig, nil, cfg.Name)
	if err != nil {
		return "", fmt.Errorf("failed to create container %s: %w", cfg.Name, err)
	}

	return resp.ID, nil
}

// StartContainer starts a container by ID.
func (d *DockerRuntime) StartContainer(ctx context.Context, containerID string) error {
	return d.cli.ContainerStart(ctx, containerID, container.StartOptions{})
}

// StopContainer stops a running container with graceful timeout.
func (d *DockerRuntime) StopContainer(ctx context.Context, containerID string, timeoutSec *int) error {
	stopOptions := container.StopOptions{}
	if timeoutSec != nil {
		stopOptions.Timeout = timeoutSec
	}
	return d.cli.ContainerStop(ctx, containerID, stopOptions)
}

// RemoveContainer deletes a container.
func (d *DockerRuntime) RemoveContainer(ctx context.Context, containerID string, force bool) error {
	return d.cli.ContainerRemove(ctx, containerID, container.RemoveOptions{
		Force:         force,
		RemoveVolumes: true,
	})
}

// InspectContainer queries detailed container metadata.
func (d *DockerRuntime) InspectContainer(ctx context.Context, containerID string) (*ContainerInspect, error) {
	inspect, err := d.cli.ContainerInspect(ctx, containerID)
	if err != nil {
		return nil, fmt.Errorf("failed to inspect container %s: %w", containerID, err)
	}

	res := &ContainerInspect{
		ID:         inspect.ID,
		Name:       inspect.Name,
		Image:      inspect.Config.Image,
		State:      inspect.State.Status,
		Running:    inspect.State.Running,
		ExitCode:   inspect.State.ExitCode,
		StateError: inspect.State.Error,
		OOMKilled:  inspect.State.OOMKilled,
		Labels:     inspect.Config.Labels,
		Ports:      make(map[string]string),
	}
	if inspect.Config != nil {
		res.Cmd = inspect.Config.Cmd
		res.Entrypoint = inspect.Config.Entrypoint
	}

	if inspect.NetworkSettings != nil && inspect.NetworkSettings.Ports != nil {
		for port, bindings := range inspect.NetworkSettings.Ports {
			if len(bindings) > 0 && bindings[0].HostPort != "" {
				res.Ports[string(port)] = bindings[0].HostPort
			}
		}
	}
	if len(res.Ports) == 0 && inspect.HostConfig != nil && inspect.HostConfig.PortBindings != nil {
		for port, bindings := range inspect.HostConfig.PortBindings {
			if len(bindings) > 0 && bindings[0].HostPort != "" {
				res.Ports[string(port)] = bindings[0].HostPort
			}
		}
	}

	if inspect.State.Health != nil {
		res.Health = inspect.State.Health.Status
		res.FailingStreak = inspect.State.Health.FailingStreak
		if len(inspect.State.Health.Log) > 0 {
			res.HealthLog = make([]HealthLogEntry, 0, len(inspect.State.Health.Log))
			for _, entry := range inspect.State.Health.Log {
				if entry == nil {
					continue
				}
				res.HealthLog = append(res.HealthLog, HealthLogEntry{
					Start:    entry.Start,
					End:      entry.End,
					ExitCode: entry.ExitCode,
					Output:   strings.TrimSpace(entry.Output),
				})
			}
			if len(res.HealthLog) > 0 {
				last := res.HealthLog[len(res.HealthLog)-1]
				res.LastHealthLog = &last
			}
		}
	}
	res.RestartCount = inspect.RestartCount

	if inspect.NetworkSettings != nil {
		res.IPAddress = inspect.NetworkSettings.IPAddress
		if res.IPAddress == "" && inspect.NetworkSettings.Networks != nil {
			for _, endpoint := range inspect.NetworkSettings.Networks {
				if endpoint != nil && endpoint.IPAddress != "" {
					res.IPAddress = endpoint.IPAddress
					break
				}
			}
		}
	}

	if t, err := time.Parse(time.RFC3339Nano, inspect.State.StartedAt); err == nil {
		res.StartedAt = t
	}
	if t, err := time.Parse(time.RFC3339Nano, inspect.State.FinishedAt); err == nil {
		res.FinishedAt = t
	}

	return res, nil
}

// ListContainers returns containers matching criteria.
func (d *DockerRuntime) ListContainers(ctx context.Context, all bool) ([]ContainerSummary, error) {
	list, err := d.cli.ContainerList(ctx, container.ListOptions{All: all})
	if err != nil {
		return nil, fmt.Errorf("failed to list containers: %w", err)
	}

	summaries := make([]ContainerSummary, 0, len(list))
	for _, c := range list {
		summaries = append(summaries, ContainerSummary{
			ID:      c.ID,
			Names:   c.Names,
			Image:   c.Image,
			State:   c.State,
			Status:  c.Status,
			Labels:  c.Labels,
			Created: c.Created,
		})
	}

	return summaries, nil
}

// GetContainerLogs returns a stream of stdout/stderr logs from the container.
func (d *DockerRuntime) GetContainerLogs(ctx context.Context, containerID string) (io.ReadCloser, error) {
	return d.GetContainerLogsSince(ctx, containerID, "")
}

// GetContainerLogsSince returns a stream of stdout/stderr logs from the container since a given timestamp or duration.
func (d *DockerRuntime) GetContainerLogsSince(ctx context.Context, containerID string, since string) (io.ReadCloser, error) {
	opts := container.LogsOptions{
		ShowStdout: true,
		ShowStderr: true,
		Follow:     false,
		Timestamps: true,
	}
	if since != "" {
		opts.Since = since
	} else {
		// Bound initial backfill when no durable cursor exists yet so long-running
		// containers do not flood the harvester ring buffer on agent startup.
		opts.Tail = "200"
	}
	return d.cli.ContainerLogs(ctx, containerID, opts)
}

// StreamContainerLogs follows live stdout/stderr logs from a container starting from since.
func (d *DockerRuntime) StreamContainerLogs(ctx context.Context, containerID string, since string) (io.ReadCloser, error) {
	opts := container.LogsOptions{
		ShowStdout: true,
		ShowStderr: true,
		Follow:     true,
		Timestamps: true,
	}
	if since != "" {
		opts.Since = since
	} else {
		// Bound initial backfill when no durable cursor exists yet so long-running
		// containers do not flood the harvester ring buffer on agent startup.
		opts.Tail = "200"
	}
	return d.cli.ContainerLogs(ctx, containerID, opts)
}

// SubscribeContainerEvents streams Docker container lifecycle events until ctx is cancelled.
func (d *DockerRuntime) SubscribeContainerEvents(ctx context.Context) (<-chan ContainerEvent, <-chan error) {
	outEvents := make(chan ContainerEvent, 64)
	outErrs := make(chan error, 1)

	if d == nil || d.cli == nil {
		close(outEvents)
		outErrs <- fmt.Errorf("docker client is nil")
		close(outErrs)
		return outEvents, outErrs
	}

	filterArgs := filters.NewArgs(
		filters.Arg("type", "container"),
	)
	msgCh, errCh := d.cli.Events(ctx, types.EventsOptions{
		Filters: filterArgs,
	})

	go func() {
		defer close(outEvents)
		defer close(outErrs)
		for {
			select {
			case <-ctx.Done():
				return
			case err, ok := <-errCh:
				if ok && err != nil {
					outErrs <- err
				}
				return
			case msg, ok := <-msgCh:
				if !ok {
					return
				}
				ts := time.Now().UTC()
				if msg.TimeNano > 0 {
					ts = time.Unix(0, msg.TimeNano).UTC()
				} else if msg.Time > 0 {
					ts = time.Unix(msg.Time, 0).UTC()
				}
				attrs := make(map[string]string, len(msg.Actor.Attributes))
				for k, v := range msg.Actor.Attributes {
					attrs[k] = v
				}
				ev := ContainerEvent{
					ContainerID: msg.Actor.ID,
					Action:      string(msg.Action),
					Time:        ts,
					Attributes:  attrs,
				}
				select {
				case outEvents <- ev:
				case <-ctx.Done():
					return
				}
			}
		}
	}()

	return outEvents, outErrs
}

// GetContainerStats returns a stream of container resource usage statistics.
func (d *DockerRuntime) GetContainerStats(ctx context.Context, containerID string) (io.ReadCloser, error) {
	resp, err := d.cli.ContainerStats(ctx, containerID, false)
	if err != nil {
		return nil, err
	}
	return resp.Body, nil
}

// ExecContainerStream streams container exec stdout and stderr directly to writers with bounded memory.
func (d *DockerRuntime) ExecContainerStream(ctx context.Context, containerID string, cmd []string, env []string, stdin io.Reader, stdout io.Writer, stderr io.Writer) (int, error) {
	if d.cli == nil {
		return -1, fmt.Errorf("docker client is nil")
	}

	execConfig := types.ExecConfig{
		Cmd:          cmd,
		Env:          env,
		AttachStdout: stdout != nil,
		AttachStderr: stderr != nil,
		AttachStdin:  stdin != nil,
	}

	execCreateResp, err := d.cli.ContainerExecCreate(ctx, containerID, execConfig)
	if err != nil {
		return -1, fmt.Errorf("failed to create container exec for %s: %w", containerID, err)
	}

	attachResp, err := d.cli.ContainerExecAttach(ctx, execCreateResp.ID, types.ExecStartCheck{})
	if err != nil {
		return -1, fmt.Errorf("failed to attach to container exec: %w", err)
	}
	defer attachResp.Close()

	if stdin != nil {
		go func() {
			_, _ = io.Copy(attachResp.Conn, stdin)
			_ = attachResp.CloseWrite()
		}()
	}

	if stdout == nil {
		stdout = io.Discard
	}
	if stderr == nil {
		stderr = io.Discard
	}

	_, err = stdcopy.StdCopy(stdout, stderr, attachResp.Reader)
	if err != nil && err != io.EOF {
		return -1, fmt.Errorf("failed reading exec stream: %w", err)
	}

	inspectResp, err := d.cli.ContainerExecInspect(ctx, execCreateResp.ID)
	if err != nil {
		return 0, nil
	}

	return inspectResp.ExitCode, nil
}

// ExecContainer executes a command inside a running container with optional environment and stdin.
func (d *DockerRuntime) ExecContainer(ctx context.Context, containerID string, cmd []string, env []string, stdin io.Reader) ([]byte, []byte, int, error) {
	var stdoutBuf, stderrBuf bytes.Buffer
	code, err := d.ExecContainerStream(ctx, containerID, cmd, env, stdin, &stdoutBuf, &stderrBuf)
	return stdoutBuf.Bytes(), stderrBuf.Bytes(), code, err
}

func _legacyExecContainer_unused(d *DockerRuntime, ctx context.Context, containerID string, cmd []string, env []string, stdin io.Reader) ([]byte, []byte, int, error) {
	if d.cli == nil {
		return nil, nil, -1, fmt.Errorf("docker client is nil")
	}

	execConfig := types.ExecConfig{
		Cmd:          cmd,
		Env:          env,
		AttachStdout: true,
		AttachStderr: true,
		AttachStdin:  stdin != nil,
	}

	execCreateResp, err := d.cli.ContainerExecCreate(ctx, containerID, execConfig)
	if err != nil {
		return nil, nil, -1, fmt.Errorf("failed to create container exec for %s: %w", containerID, err)
	}

	attachResp, err := d.cli.ContainerExecAttach(ctx, execCreateResp.ID, types.ExecStartCheck{})
	if err != nil {
		return nil, nil, -1, fmt.Errorf("failed to attach to container exec: %w", err)
	}
	defer attachResp.Close()

	if stdin != nil {
		go func() {
			_, _ = io.Copy(attachResp.Conn, stdin)
			_ = attachResp.CloseWrite()
		}()
	}

	var stdoutBuf, stderrBuf bytes.Buffer
	_, err = stdcopy.StdCopy(&stdoutBuf, &stderrBuf, attachResp.Reader)
	if err != nil && err != io.EOF {
		return stdoutBuf.Bytes(), stderrBuf.Bytes(), -1, fmt.Errorf("failed reading exec stream: %w", err)
	}

	inspectResp, err := d.cli.ContainerExecInspect(ctx, execCreateResp.ID)
	if err != nil {
		return stdoutBuf.Bytes(), stderrBuf.Bytes(), 0, nil
	}

	return stdoutBuf.Bytes(), stderrBuf.Bytes(), inspectResp.ExitCode, nil
}
