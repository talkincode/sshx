package e2e

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

// Uses a private loopback SSH server and a Linux Docker CLI container. All
// services share a uniquely named, network-disabled Compose project. The
// fixture image must already be available locally (docker pull docker:28-cli).
func TestDockerVerifyAfterLostAcknowledgement(t *testing.T) {
	if testing.Short() || os.Getenv("SSHX_E2E_REAL_DOCKER") != "1" {
		t.Skip("requires SSHX_E2E_REAL_DOCKER=1, local Linux Docker and cached docker:28-cli")
	}
	project := "sshxverify" + randomHex(t, 8)
	image := project + ":release"
	remote := project + "-cli"
	fixture := t.TempDir()
	const compose = "/project/compose.yaml"
	composeFile := fmt.Sprintf(`name: %s
services:
  app:
    image: ${APP_IMAGE:-%s:previous}
    entrypoint: ["sleep", "180"]
    network_mode: none
    stop_grace_period: 1s
    healthcheck:
      test: ["CMD", "true"]
      interval: 1s
  worker:
    image: ${APP_IMAGE:-%s:previous}
    entrypoint: ["sleep", "180"]
    network_mode: none
`, project, project, project)
	require.NoError(t, os.WriteFile(filepath.Join(fixture, "compose.yaml"), []byte(composeFile), 0o600))

	docker := func(args ...string) string {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		output, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput() // #nosec G204 -- fixture-generated Docker operations on isolated resources.
		require.NoError(t, err, "%v: %s", args, output)
		return strings.TrimSpace(string(output))
	}
	// Resolve the client endpoint before the compiled CLI's HOME is isolated.
	endpoint := os.Getenv("DOCKER_HOST")
	if endpoint == "" || os.Getenv("DOCKER_CONTEXT") != "" {
		endpoint = docker("context", "inspect", "--format", "{{.Endpoints.docker.Host}}")
	}
	require.True(t, strings.HasPrefix(endpoint, "unix://"), "fixture requires a local Unix-socket Docker daemon")
	require.Equal(t, "linux", docker("info", "--format", "{{.OSType}}"))
	docker("run", "-d", "--pull=never", "--name", remote, "--network=none", "--read-only",
		"--mount", "type=bind,source=/var/run/docker.sock,target=/var/run/docker.sock",
		"--mount", "type=bind,readonly,source="+fixture+",target=/project",
		"--entrypoint", "sleep", "docker:28-cli", "240")
	t.Cleanup(func() { docker("rm", "-f", remote) })
	t.Log("remote", docker("exec", remote, "docker", "compose", "version"))
	// Commit gives the service a single-platform local image, including on
	// containerd stores where the cached CLI image is a multi-platform index.
	docker("commit", "--change", "LABEL sshx.e2e="+project, remote, image)
	t.Cleanup(func() { docker("image", "rm", image) })
	previous := project + ":previous"
	docker("commit", "--change", "LABEL sshx.e2e=previous-"+project, remote, previous)
	t.Cleanup(func() { docker("image", "rm", previous) })
	t.Cleanup(func() {
		ids := strings.Fields(docker("ps", "--all", "--quiet", "--filter", "label=com.docker.compose.project="+project))
		if len(ids) != 0 {
			docker(append([]string{"rm", "-f"}, ids...)...)
		}
	})
	sourceID := docker("image", "inspect", "--format", `{{.Id}}`, image)
	container := func(service string) string {
		return docker("ps", "--quiet", "--filter", "label=com.docker.compose.project="+project, "--filter", "label=com.docker.compose.service="+service)
	}
	docker("exec", remote, "docker", "compose", "--file", compose, "up", "-d", "--pull", "never", "app")
	oldContainer := container("app")
	require.NotEmpty(t, oldContainer)
	var upCalls atomic.Int32
	options := privateShellServerOptions(t, func(ch ssh.Channel, command, role string) {
		if role != "operator" {
			sendExitStatus(ch, 13)
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "docker", "exec", remote, "sh", "-c", command) // #nosec G204 -- random loopback SSH credentials, temporary Linux CLI container.
		cmd.Stdout, cmd.Stderr = ch, ch.Stderr()
		deploy := strings.Contains(command, "up -d ")
		if deploy {
			upCalls.Add(1)
		}
		if err := cmd.Run(); err != nil {
			var exit *exec.ExitError
			if errors.As(err, &exit) && exit.ExitCode() >= 0 {
				sendExitStatus(ch, uint32(exit.ExitCode())) // #nosec G115 -- nonnegative process exit status.
			} else {
				sendExitStatus(ch, 126)
			}
			return
		}
		if !deploy {
			sendExitStatus(ch, 0)
		}
		// After a successful up, closing the SSH channel without its exit-status
		// packet loses the acknowledgement while preserving the running container.
	})
	server := startSSHServer(t, options)
	home := t.TempDir()
	call := func(action, service, expected, role string) (cliResult, dockerVerifyResult) {
		t.Helper()
		args := []string{"docker", action, image, "-h=" + server.host, "-p=" + server.port, "-u=" + role, "--no-key",
			"--json", "--compose=" + compose, "--service=" + service, "--image-var=APP_IMAGE", "--image-id=" + expected}
		host, password := endpoint, options.operatorPassword
		if role == "reader" {
			password = options.readerPassword
		}
		if action == "deploy" {
			args = append(args, "--accept-unknown-host")
		} else {
			host = "unix://" + filepath.Join(home, "absent.sock")
		}
		result := runSSHX(t, home, args, map[string]string{"SSH_PASSWORD": password, "DOCKER_HOST": host, "DOCKER_CONTEXT": "", "SSHX_NO_AUDIT": "false"})
		var envelope dockerVerifyResult
		require.NoError(t, json.Unmarshal([]byte(result.stdout), &envelope), "%s %s", result.stdout, result.stderr)
		return result, envelope
	}
	deployed, original := call("deploy", "app", sourceID, "operator")
	require.NotZero(t, deployed.exitCode, deployed.stdout)
	require.Equal(t, "unknown", original.Completion, deployed.stdout+deployed.stderr)
	// This can differ from .Id on containerd stores. A fresh verify call takes
	// the config ID, not the local manifest pin accepted for deploy.
	imageID := original.Docker.Outcome.ImageID
	require.Regexp(t, `^sha256:[a-f0-9]{64}$`, imageID)
	require.EqualValues(t, 1, upCalls.Load())
	before := container("app")
	require.NotEqual(t, oldContainer, before)
	require.NotEmpty(t, before)
	check, observed := call("verify", "app", imageID, "operator")
	require.Zero(t, check.exitCode, check.stdout+check.stderr)
	require.True(t, observed.Verified)
	require.NotEmpty(t, original.ExecutionID)
	require.NotEmpty(t, observed.ExecutionID)
	require.NotEqual(t, original.ExecutionID, observed.ExecutionID)
	audit := runSSHX(t, home, []string{"audit", "query", "--json"}, nil)
	require.Zero(t, audit.exitCode, audit.stderr)
	var history struct {
		Events []dockerVerifyResult `json:"events"`
	}
	require.NoError(t, json.Unmarshal([]byte(audit.stdout), &history))
	completions := make(map[string]string)
	for _, event := range history.Events {
		completions[event.ExecutionID] = event.Completion
	}
	require.Equal(t, map[string]string{original.ExecutionID: "unknown", observed.ExecutionID: "completed"}, completions)
	require.Equal(t, "match", observed.Docker.Outcome.RuntimeImageStatus)
	require.True(t, observed.Docker.Outcome.ImageVerified)
	require.Equal(t, "healthy", observed.Docker.Outcome.Health)
	require.Equal(t, "mismatch", observed.Docker.Outcome.ComposeImageStatus)
	require.Equal(t, project+":previous", observed.Docker.Outcome.ComposeImage)
	require.Equal(t, before, container("app"))
	require.Equal(t, "unchanged", observed.ChangeState)
	require.False(t, observed.Docker.Outcome.MutationAttempted)

	wrong := "sha256:" + strings.Repeat("0", 64)
	check, observed = call("verify", "app", wrong, "operator")
	require.NotZero(t, check.exitCode)
	require.Equal(t, "verification_failed", observed.ErrorKind, check.stdout)
	require.Equal(t, "mismatch", observed.Docker.Outcome.RuntimeImageStatus)
	require.False(t, observed.Verified)
	denied, evidence := call("verify", "app", imageID, "reader")
	require.NotZero(t, denied.exitCode)
	require.False(t, evidence.Verified)
	require.Equal(t, "completed", evidence.Completion, denied.stdout)
	require.Equal(t, "remote_exit", evidence.ErrorKind)
	require.Equal(t, 13, evidence.Docker.Outcome.RemoteExitCode)
	require.Equal(t, "unknown", evidence.Docker.Outcome.RuntimeImageStatus)
	require.False(t, evidence.Docker.Outcome.MutationAttempted)

	// Seed a second service independently; sshx never starts it.
	docker("exec", "-e", "APP_IMAGE="+image, remote, "docker", "compose", "--file", compose, "up", "-d", "--pull", "never", "worker")
	check, observed = call("verify", "worker", imageID, "operator")
	require.Zero(t, check.exitCode, check.stdout+check.stderr)
	require.Equal(t, "running", observed.Docker.Outcome.Health)
	require.True(t, observed.Docker.Outcome.DeployVerified)
	require.Equal(t, before, container("app"))
	// Keep the current container and create a second replica from the previous
	// persisted reference, reproducing a service split across two releases.
	docker("exec", remote, "docker", "compose", "--file", compose, "up", "-d", "--no-recreate", "--scale", "app=2", "--pull", "never", "app")
	replicas := strings.Fields(container("app"))
	require.Len(t, replicas, 2)
	check, observed = call("verify", "app", imageID, "operator")
	require.NotZero(t, check.exitCode)
	require.Equal(t, "verification_failed", observed.ErrorKind, check.stdout)
	require.Equal(t, "mixed", observed.Docker.Outcome.RuntimeImageStatus)
	require.ElementsMatch(t, replicas, strings.Fields(container("app")))
	require.EqualValues(t, 1, upCalls.Load(), "verify must never deploy again")
}

type dockerVerifyResult struct {
	ExecutionID string `json:"execution_id"`
	Completion  string `json:"completion"`
	ChangeState string `json:"change_state"`
	Verified    bool   `json:"verified"`
	ErrorKind   string `json:"error_kind"`
	Docker      struct {
		Outcome struct {
			ImageID            string `json:"image_id"`
			RuntimeImageStatus string `json:"runtime_image_status"`
			ImageVerified      bool   `json:"image_verified"`
			DeployVerified     bool   `json:"deploy_verified"`
			ComposeImageStatus string `json:"compose_image_status"`
			ComposeImage       string `json:"compose_image"`
			RemoteExitCode     int    `json:"remote_exit_code"`
			Health             string `json:"health"`
			MutationAttempted  bool   `json:"mutation_attempted"`
		} `json:"outcome"`
	} `json:"docker"`
}
