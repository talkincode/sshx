package dockerops

import (
	"compress/gzip"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/talkincode/sshx/internal/execution"
	"github.com/talkincode/sshx/internal/sshclient"
)

var (
	fixtureID     = "sha256:" + strings.Repeat("a", 64)
	fixtureSource = "sha256:" + strings.Repeat("b", 64)
	oldID         = "sha256:" + strings.Repeat("c", 64)
	containerID   = strings.Repeat("d", 64)
)

func fixtureImage() Image {
	return Image{Reference: "fixture/web:v1", ID: fixtureID, SourceID: fixtureSource, Platform: "linux/amd64"}
}

type expectedCall struct {
	command string
	result  sshclient.ExecResult
	err     error
}

type scriptedRemote struct {
	t      *testing.T
	calls  []expectedCall
	stream func(io.ReadCloser) (sshclient.ExecResult, error)
}

func (r *scriptedRemote) RunCommandWithInput(command string, _ []byte) (sshclient.ExecResult, error) {
	r.t.Helper()
	require.NotEmpty(r.t, r.calls, command)
	next := r.calls[0]
	r.calls = r.calls[1:]
	require.Contains(r.t, command, next.command)
	return next.result, next.err
}

func (r *scriptedRemote) RunSudoCommandWithInput(command string, input []byte) (sshclient.ExecResult, error) {
	r.t.Helper()
	require.True(r.t, strings.HasPrefix(command, "sudo sh -c "))
	return r.RunCommandWithInput(command, input)
}

func (r *scriptedRemote) RunCommandStream(command string, stdin io.ReadCloser, _ bool) (sshclient.ExecResult, error) {
	r.t.Helper()
	require.Equal(r.t, "docker image load --quiet", command)
	require.NotNil(r.t, r.stream)
	defer func() { require.NoError(r.t, stdin.Close()) }()
	return r.stream(stdin)
}

func succeeds(command, stdout string) expectedCall {
	return expectedCall{command: command, result: sshclient.ExecResult{Stdout: stdout, Started: true, ExitObserved: true}}
}

func absentImage(reference string) expectedCall {
	return expectedCall{command: quote(reference), result: sshclient.ExecResult{ExitCode: 1, Stderr: "Error response from daemon: No such image: " + reference, Started: true, ExitObserved: true}}
}

const classicStoreStatus = `{"driver":"overlay2","status":[["Backing Filesystem","extfs"]]}`

func classicStoreCall() expectedCall { return succeeds("docker info", classicStoreStatus) }

func classicInspect(id string) string { return `{"id":"` + id + `","descriptor":null}` }

func TestValidateReferenceAndOptions(t *testing.T) {
	for _, ref := range []string{"test:v1", "my_team/app:2026-12-04.1", "registry.example.com:5000/app:git-abcd", "[2001:db8::1]:5000/app:V1"} {
		require.NoError(t, ValidateReference(ref), ref)
	}
	for _, ref := range []string{"test", "test:latest", "test:V1;whoami", "Company/App:v1", "registry:bad/app:1", "-test:v1", "test@" + fixtureID} {
		require.Error(t, ValidateReference(ref), ref)
	}
	require.Equal(t, normalizedReference("busybox:v1"), normalizedReference("docker.io/library/busybox:v1"))
	for _, variable := range []string{"PATH", "DOCKER_IMAGE", "COMPOSE_IMAGE", "APP_IMAGE=elsewhere"} {
		require.Error(t, ValidateOptions(Options{ComposeFile: "/srv/compose.yaml", Service: "web", ImageVariable: variable}))
	}
	require.NoError(t, ValidateOptions(Options{ComposeFile: "/srv/my app/compose.yaml", Service: "web", ImageVariable: "APP_IMAGE"}))
}

func TestExecuteSkipsExactTagAndRefusesConflict(t *testing.T) {
	for _, tc := range []struct {
		name     string
		existing string
		kind     string
	}{
		{name: "same", existing: fixtureID},
		{name: "conflict", existing: oldID, kind: execution.ErrorKindPrecondition},
	} {
		t.Run(tc.name, func(t *testing.T) {
			image := fixtureImage()
			remote := &scriptedRemote{t: t, calls: []expectedCall{
				succeeds("docker version", "linux/amd64"),
				succeeds(quote(image.Reference), classicInspect(tc.existing)),
				classicStoreCall(),
			}}
			out, err := Execute(t.Context(), remote, image, Options{})
			require.Equal(t, tc.kind, execution.Classify(err))
			require.Equal(t, err == nil, out.Skipped)
			require.Equal(t, err == nil, out.ImageVerified)
			require.False(t, out.Attempted)
			require.Empty(t, remote.calls)
		})
	}
}

func TestExecuteDoesNotTrustMatchingConfigAnnotationOnRemoteTag(t *testing.T) {
	image := fixtureImage()
	manifest, descriptor := makeTestManifest(ociManifest, oldID)
	d := &imageDescriptor{blobDescriptor: descriptor, Annotations: map[string]string{"config.digest": fixtureID}}
	remote := &scriptedRemote{t: t, calls: []expectedCall{
		succeeds("docker version", "linux/amd64"),
		succeeds(quote(image.Reference), testInspectJSON(t, d.Digest, d)),
		succeeds("docker image save "+quote(d.Digest)+" | tar -xOf - "+quote(d.blobPath()), manifest),
	}}
	out, err := Execute(t.Context(), remote, image, Options{})
	require.Equal(t, execution.ErrorKindProtocol, execution.Classify(err))
	require.ErrorContains(t, err, "config.digest does not match")
	require.False(t, out.ImageVerified)
	require.False(t, out.Attempted)
	require.Empty(t, remote.calls)
}

func TestComposeVerifiesSelectedServiceImageAndHealth(t *testing.T) {
	image := fixtureImage()
	config := `{"services":{"db":{"image":"another/service:v9"},"web":{"image":"docker.io/fixture/web:v1"}}}`
	remote := &scriptedRemote{t: t, calls: []expectedCall{
		succeeds("docker version", "linux/amd64"),
		succeeds("config --format json 'web'", config),
		succeeds("up --help", " --no-build --no-deps --pull --wait --wait-timeout"),
		succeeds("ps --all --quiet 'web'", containerID),
		succeeds("docker container inspect", containerID+" "+oldID+" running none service - - -"),
		succeeds(quote(oldID), classicInspect(oldID)),
		classicStoreCall(),
		succeeds(quote(image.Reference), classicInspect(fixtureID)),
		succeeds("config --format json 'web'", config),
		succeeds(quote(image.Reference), classicInspect(fixtureID)),
		succeeds("up -d --no-deps --no-build --pull never --wait --wait-timeout 60 'web'", ""),
		succeeds("ps --all --quiet 'web'", containerID),
		succeeds("docker container inspect", containerID+" "+fixtureID+" running healthy service - - -"),
		succeeds(quote(fixtureID), classicInspect(fixtureID)),
	}}
	out, err := Execute(t.Context(), remote, image, Options{ComposeFile: "/srv/app/compose.yml", Service: "web"})
	require.NoError(t, err)
	require.True(t, out.Skipped)
	require.True(t, out.DeployVerified)
	require.Equal(t, "healthy", out.Health)
	require.Equal(t, oldID, out.PreviousImageID)
	require.Equal(t, fixtureID, out.Containers[0].ImageID)
	require.Empty(t, remote.calls)
}

func TestExecuteStreamsImmutableImageAndTagsVerifiedContent(t *testing.T) {
	installTestDocker(t, `test "$*" = `+quote("image save "+fixtureSource)+` || exit 17`+"\n"+`printf 'mock archive'`)
	image := fixtureImage()
	var progress int64
	remote := &scriptedRemote{t: t, calls: []expectedCall{
		succeeds("docker version", "linux/amd64"),
		absentImage(image.Reference),
		absentImage(fixtureSource),
		absentImage(fixtureID),
		absentImage(fixtureSource),
		succeeds(quote(fixtureID), classicInspect(fixtureID)),
		classicStoreCall(),
		succeeds("docker image tag "+quote(fixtureID)+" "+quote(image.Reference), "tagged"),
		succeeds(quote(image.Reference), classicInspect(fixtureID)),
	}}
	remote.stream = func(stdin io.ReadCloser) (sshclient.ExecResult, error) {
		decoded, err := gzip.NewReader(stdin)
		require.NoError(t, err)
		content, err := io.ReadAll(decoded)
		require.NoError(t, err)
		require.NoError(t, decoded.Close())
		require.Equal(t, "mock archive", string(content))
		return sshclient.ExecResult{Started: true, ExitObserved: true}, nil
	}
	out, err := Execute(t.Context(), remote, image, Options{Compression: "gzip", Progress: func(bytes int64) { progress = bytes }})
	require.NoError(t, err)
	require.True(t, out.ImageLoaded)
	require.True(t, out.ImageVerified)
	require.True(t, out.TagPublished)
	require.False(t, out.Skipped)
	require.Greater(t, out.BytesSent, int64(0))
	require.Equal(t, out.BytesSent, progress)
	require.Empty(t, remote.calls)
}

func TestExecuteVerifiesReassignedManifestAfterLoad(t *testing.T) {
	for _, configID := range []string{fixtureID, oldID} {
		t.Run(configID, func(t *testing.T) {
			image := fixtureImage()
			image.SourceID = fixtureID // classic source; remote containerd uses a manifest ID
			installTestDocker(t, `test "$*" = `+quote("image save "+fixtureID)+` || exit 17`+"\n"+`printf 'mock archive'`)
			manifest, descriptor := makeTestManifest(dockerManifest, configID)
			inspect := testInspectJSON(t, descriptor.Digest, &imageDescriptor{blobDescriptor: descriptor})
			remote := &scriptedRemote{t: t, calls: []expectedCall{
				succeeds("docker version", "linux/amd64"),
				absentImage(image.Reference),
				absentImage(fixtureID),
				absentImage(fixtureID),
				succeeds(quote(descriptor.Digest), inspect),
				succeeds("docker image save "+quote(descriptor.Digest)+" | tar -xOf - "+quote(descriptor.blobPath()), manifest),
			}}
			if configID == fixtureID {
				remote.calls = append(remote.calls,
					succeeds("docker image tag "+quote(descriptor.Digest)+" "+quote(image.Reference), "tagged"),
					succeeds(quote(image.Reference), inspect),
				)
			}
			remote.stream = func(stdin io.ReadCloser) (sshclient.ExecResult, error) {
				data, err := io.ReadAll(stdin)
				require.NoError(t, err)
				require.Equal(t, "mock archive", string(data))
				return sshclient.ExecResult{Started: true, ExitObserved: true, Stdout: "Loaded image ID: " + descriptor.Digest + "\n"}, nil
			}
			out, err := Execute(t.Context(), remote, image, Options{})
			require.Equal(t, fixtureID, out.ImageID)
			if configID == fixtureID {
				require.NoError(t, err)
				require.True(t, out.TagPublished)
				require.True(t, out.ImageVerified)
			} else {
				require.Equal(t, "verification_failed", execution.Classify(err))
				require.False(t, out.ImageVerified)
				require.False(t, out.TagPublished)
			}
			require.Empty(t, remote.calls)
		})
	}
}

func TestInterruptStopsBeforeTagOrCompose(t *testing.T) {
	installTestDocker(t, `printf 'mock archive'`)
	image := fixtureImage()
	remote := &scriptedRemote{t: t, calls: []expectedCall{
		succeeds("docker version", "linux/amd64"),
		absentImage(image.Reference),
		absentImage(fixtureSource),
		absentImage(fixtureID),
	}}
	remote.stream = func(io.ReadCloser) (sshclient.ExecResult, error) {
		return sshclient.ExecResult{StartAttempted: true}, errors.New("transport closed")
	}
	out, err := Execute(t.Context(), remote, image, Options{})
	require.Error(t, err)
	require.Equal(t, "load", out.Stage)
	require.Equal(t, "unknown", out.Completion)
	require.True(t, out.Attempted)
	require.False(t, out.ImageVerified)
	require.False(t, out.TagPublished)
	require.Empty(t, remote.calls)
}

func installTestDocker(t *testing.T, body string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("mock Docker executable uses a POSIX shell")
	}
	bin := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(bin, "docker"), []byte("#!/bin/sh\n"+body+"\n"), 0o700)) //nolint:gosec // executable needed in this test's private directory
	t.Setenv("PATH", bin)
}
