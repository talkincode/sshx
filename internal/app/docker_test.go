package app

import (
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/talkincode/sshx/internal/execution"
)

func TestDockerDryRunDescribesImageAndComposeWithoutDocker(t *testing.T) {
	config := ParseArgs([]string{
		"sshx", "docker", "deploy", "-h=192.0.2.10", "myapp:git-test",
		"--compose=/srv/myapp/compose.yaml", "--service=api",
		"--image-var=APP_IMAGE", "--wait-timeout=45s", "--compression=gzip",
		"--dry-run", "--json",
	})
	t.Setenv("PATH", t.TempDir())
	prepared, err := prepareOperation(config)
	require.NoError(t, err)
	require.Equal(t, "docker-deploy", prepared.preview.Action)
	require.True(t, prepared.preview.WouldMutateRemote)
	require.False(t, prepared.preview.WouldWriteLocalState)
	require.False(t, prepared.plan.Bindable)
	require.Equal(t, "myapp:git-test", prepared.plan.Inputs["image"])
	require.Equal(t, "APP_IMAGE", prepared.plan.Inputs["image_var"])
	require.Equal(t, "api", prepared.plan.Inputs["service"])
	require.Equal(t, "gzip", prepared.plan.Inputs["compression"])
}

func TestDockerRejectsUnexpectedFlagsAndUnbindableReview(t *testing.T) {
	config := ParseArgs([]string{"sshx", "docker", "push", "-h=192.0.2.10", "myapp:v1", "--compose", "--json"})
	require.Contains(t, config.ArgumentError, "--compose")
	require.True(t, config.JSONOutput)

	config = ParseArgs([]string{"sshx", "docker", "push", "-h=192.0.2.10", "myapp:v1"})
	prepared, err := prepareOperation(config)
	require.NoError(t, err)
	require.ErrorContains(t, prepared.plan.CheckExpected(prepared.plan.PlanHash), "Docker image tag is mutable")

	config = ParseArgs([]string{"sshx", "docker", "push", "-h=192.0.2.10", "myapp:v1", "--image-id=sha256:" + strings.Repeat("a", 64)})
	pinned, err := prepareOperation(config)
	require.NoError(t, err)
	require.NotEqual(t, prepared.plan.PlanHash, pinned.plan.PlanHash)
	require.Equal(t, config.DockerImageID, pinned.plan.Inputs["image_id"])
}

func TestDockerInvalidReferenceIsOmittedFromOperationEvidence(t *testing.T) {
	config := ParseArgs([]string{
		"sshx", "docker", "push", "-h=192.0.2.10",
		"https://user:password@example.invalid/myapp:v1", "--image-id=invalid",
	})
	op := newDockerOperation(config)
	require.Empty(t, op.Image)
	require.Empty(t, op.ImageID)
}

func TestDockerVerifyPlanAndAdmission(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	id := "sha256:" + strings.Repeat("b", 64)
	args := []string{
		"sshx", "docker", "verify", "-h=192.0.2.10", "myapp:v1",
		"--compose=/srv/myapp/compose.yaml", "--service=api", "--image-var=APP_IMAGE",
		"--dry-run", "--json",
	}
	config := ParseArgs(args)
	_, err := prepareOperation(config)
	require.ErrorContains(t, err, "requires --image-id")

	args = append(args, "--image-id="+id)
	for _, option := range []string{"--compression=none", "--wait-timeout=10s"} {
		config = ParseArgs(append(slices.Clone(args), option))
		_, err = prepareOperation(config)
		require.ErrorContains(t, err, strings.SplitN(option, "=", 2)[0])
	}

	config = ParseArgs(args)
	prepared, err := prepareOperation(config)
	require.NoError(t, err)
	require.Equal(t, "docker-verify", prepared.preview.Action)
	require.False(t, prepared.preview.WouldMutateRemote)
	require.False(t, prepared.preview.WouldWriteRemoteState)
	require.Equal(t, execution.RiskRead, prepared.plan.Risk)
	require.Equal(t, execution.Effects{}, prepared.plan.Effects)
	require.Equal(t, id, prepared.plan.Inputs["image_id"])
	require.Equal(t, "APP_IMAGE", prepared.plan.Inputs["image_var"])

	config = ParseArgs(append(slices.Clone(args), "--sudo"))
	privileged, err := prepareOperation(config)
	require.NoError(t, err)
	require.Equal(t, execution.RiskPrivileged, privileged.plan.Risk)
	require.Equal(t, execution.Effects{Privileged: true}, privileged.plan.Effects)
}
