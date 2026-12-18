package dockerops

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/talkincode/sshx/internal/execution"
	"github.com/talkincode/sshx/internal/sshclient"
)

const ordinaryConfig = "cd '/srv/web' && docker compose --file '/srv/web/compose.yaml' config --format json 'web'"
const serviceList = "env 'WEB_IMAGE=fixture/web:v1' docker compose --file '/srv/web/compose.yaml' ps --all --quiet 'web'"

func verifyFixture(t *testing.T, calls []expectedCall) (Outcome, error) {
	t.Helper()
	t.Setenv("PATH", t.TempDir())
	remote := &scriptedRemote{t: t, calls: calls}
	opts := Options{ComposeFile: "/srv/web/compose.yaml", Service: "web", ImageVariable: "WEB_IMAGE"}
	out, err := Verify(remote, Image{Reference: "fixture/web:v1", ID: fixtureID}, opts)
	require.Empty(t, remote.calls)
	require.False(t, out.Attempted)
	require.False(t, out.DeployAttempted)
	require.Zero(t, out.BytesSent)
	require.Equal(t, "not_probed", out.ApplicationReadiness)
	return out, err
}

func TestVerifyObservesRunningImagesAndHealth(t *testing.T) {
	second := strings.Repeat("e", 64)
	cfg := succeeds(ordinaryConfig, `{"services":{"web":{"image":"docker.io/fixture/web:v1"}}}`)
	manifest, descriptor := makeTestManifest(ociManifest, fixtureID)
	manifestFields := fmt.Sprintf("%s %s %d", descriptor.Digest, descriptor.MediaType, descriptor.Size)
	cases := []struct {
		name, status, health string
		runtime              []expectedCall
	}{
		{"no healthcheck", "match", "running", []expectedCall{
			succeeds(serviceList, second[:12]+"\n"+containerID[:12]), succeeds("docker container inspect", containerID+" "+fixtureSource+" running none service "+manifestFields+"\n"+second+" "+oldID+" exited none oneoff - - -"),
			succeeds("docker image save "+quote(fixtureSource)+" | tar -xOf - "+quote(descriptor.blobPath()), manifest),
		}},
		{"unhealthy", "match", "unhealthy", []expectedCall{
			succeeds(serviceList, containerID), succeeds("docker container inspect", containerID+" "+fixtureID+" running unhealthy service - - -"),
			succeeds(quote(fixtureID), classicInspect(fixtureID)), classicStoreCall(),
		}},
		{"previous version", "mismatch", "healthy", []expectedCall{
			succeeds(serviceList, containerID), succeeds("docker container inspect", containerID+" "+oldID+" running healthy service - - -"),
			succeeds(quote(oldID), classicInspect(oldID)), classicStoreCall(),
		}},
		{"mixed replicas", "mixed", "healthy", []expectedCall{
			succeeds(serviceList, containerID+"\n"+second), succeeds("docker container inspect", containerID+" "+fixtureID+" running healthy service - - -\n"+second+" "+oldID+" running healthy service - - -"),
			succeeds(quote(fixtureID), classicInspect(fixtureID)), classicStoreCall(),
			succeeds(quote(oldID), classicInspect(oldID)),
		}},
		{"no container", "missing", "missing", []expectedCall{succeeds(serviceList, "")}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, err := verifyFixture(t, append(tc.runtime, cfg))
			if tc.status == "match" && tc.health == "running" {
				require.NoError(t, err)
				require.True(t, out.DeployVerified)
			} else {
				require.Equal(t, "verification_failed", execution.Classify(err))
				require.False(t, out.DeployVerified)
			}
			require.Equal(t, tc.status == "match", out.ImageVerified)
			require.Equal(t, tc.status, out.RuntimeImageStatus)
			require.Equal(t, tc.health, out.Health)
			require.Equal(t, "completed", out.Completion)
			require.True(t, out.ReadStarted)
			require.True(t, out.ReadExitObserved)
			require.Equal(t, "match", out.ComposeImageStatus)
		})
	}
}

func TestVerifyReportsOrdinaryConfigIndependently(t *testing.T) {
	const secret = "password=private"
	for _, tc := range []struct {
		name, status, ref, errorKind string
		config                       expectedCall
	}{
		{"old tag", "mismatch", "fixture/web:old", "", succeeds(ordinaryConfig, `{"services":{"web":{"image":"fixture/web:old","environment":{"PASS":"`+secret+`"}}}}`)},
		{"pinned", "mismatch", "fixture/web@" + fixtureSource, "", succeeds(ordinaryConfig, `{"services":{"web":{"image":"fixture/web@`+fixtureSource+`"}}}`)},
		{"unversioned", "mismatch", "fixture/web:latest", "", succeeds(ordinaryConfig, `{"services":{"web":{"image":"fixture/web:latest"}}}`)},
		{"invalid reference", "unresolved", "", "", succeeds(ordinaryConfig, `{"services":{"web":{"image":"`+secret+`"}}}`)},
		{"missing service", "unresolved", "", execution.ErrorKindPrecondition, succeeds(ordinaryConfig, `{"services":{}}`)},
		{"required variable", "unresolved", "", execution.ErrorKindRemoteExit, expectedCall{command: ordinaryConfig, result: sshclient.ExecResult{ExitCode: 1, ExitObserved: true, Stderr: secret}}},
		{"invalid config JSON", "unknown", "", execution.ErrorKindProtocol, succeeds(ordinaryConfig, secret)},
		{"transport", "unknown", "", execution.ErrorKindConnect, expectedCall{command: ordinaryConfig, err: dockerError(execution.ErrorKindConnect, "%s", secret)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := verifyFixture(t, []expectedCall{
				succeeds(serviceList, containerID), succeeds("docker container inspect", containerID+" "+fixtureID+" running healthy service - - -"),
				succeeds(quote(fixtureID), classicInspect(fixtureID)), classicStoreCall(), tc.config,
			})
			require.NoError(t, err)
			require.True(t, out.DeployVerified)
			require.Equal(t, "healthy", out.Health)
			require.Equal(t, tc.status, out.ComposeImageStatus)
			require.Equal(t, tc.ref, out.ComposeImage)
			require.Equal(t, tc.errorKind, out.ComposeErrorKind)
			encoded, encodeErr := json.Marshal(out)
			require.NoError(t, encodeErr)
			require.NotContains(t, string(encoded), secret)
		})
	}
}

func TestVerifyIncompleteRuntimeNeverMeansMissing(t *testing.T) {
	second := strings.Repeat("f", 64)
	cfg := succeeds(ordinaryConfig, `{"services":{"web":{"image":"fixture/web:old"}}}`)
	for _, tc := range []struct {
		name, kind      string
		runtime         []expectedCall
		knownContainers int
	}{
		{"permission denied", execution.ErrorKindRemoteExit, []expectedCall{{command: serviceList, result: sshclient.ExecResult{ExitCode: 1, ExitObserved: true, Stderr: "permission denied"}}}, 0},
		{"lost acknowledgement", execution.ErrorKindConnect, []expectedCall{{command: serviceList, result: sshclient.ExecResult{StartAttempted: true}, err: dockerError(execution.ErrorKindConnect, "connection closed")}}, 0},
		{"short inspection", execution.ErrorKindProtocol, []expectedCall{
			succeeds(serviceList, containerID+"\n"+second), succeeds("docker container inspect", containerID+" "+fixtureID+" running healthy service - - -"),
			succeeds(quote(fixtureID), classicInspect(fixtureID)), classicStoreCall(),
		}, 1},
		{"invalid state", execution.ErrorKindProtocol, []expectedCall{
			succeeds(serviceList, containerID), succeeds("docker container inspect", containerID+" "+fixtureID+" healthy running service - - -"),
		}, 0},
		{"unknown role", execution.ErrorKindProtocol, []expectedCall{
			succeeds(serviceList, containerID), succeeds("docker container inspect", containerID+" "+fixtureID+" running healthy surprise - - -"),
		}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := verifyFixture(t, append(tc.runtime, cfg))
			require.Equal(t, tc.kind, execution.Classify(err))
			require.Equal(t, "unknown", out.RuntimeImageStatus)
			require.Equal(t, "unknown", out.Health)
			require.Len(t, out.Containers, tc.knownContainers)
			require.False(t, out.DeployVerified)
			require.Equal(t, "mismatch", out.ComposeImageStatus)
			require.Equal(t, "fixture/web:old", out.ComposeImage)
		})
	}
	out, err := verifyFixture(t, []expectedCall{
		{command: serviceList, err: errors.New("no session")},
		{command: ordinaryConfig, err: errors.New("no session")},
	})
	require.Error(t, err)
	require.False(t, out.ReadAttempted)
	require.Equal(t, execution.CompletionNotStarted, out.Completion)
}

func TestVerifyDoesNotAcceptManifestPinOrUnprovenBlob(t *testing.T) {
	manifest, descriptor := makeTestManifest(ociManifest, fixtureID)
	fields := fmt.Sprintf("%s %s %d", descriptor.Digest, descriptor.MediaType, descriptor.Size)
	for _, tc := range []struct{ expected, blob, wantKind string }{
		{descriptor.Digest, manifest, "verification_failed"},
		{fixtureID, strings.Replace(manifest, fixtureID, oldID, 1), execution.ErrorKindProtocol},
	} {
		remote := &scriptedRemote{t: t, calls: []expectedCall{
			succeeds(serviceList, containerID),
			succeeds("docker container inspect", containerID+" "+descriptor.Digest+" running healthy service "+fields),
			succeeds("docker image save "+quote(descriptor.Digest)+" | tar -xOf - "+quote(descriptor.blobPath()), tc.blob),
			succeeds(ordinaryConfig, `{"services":{"web":{"image":"fixture/web:v1"}}}`),
		}}
		opts := Options{ComposeFile: "/srv/web/compose.yaml", Service: "web", ImageVariable: "WEB_IMAGE"}
		out, err := Verify(remote, Image{Reference: "fixture/web:v1", ID: tc.expected}, opts)
		require.Equal(t, tc.wantKind, execution.Classify(err))
		require.False(t, out.DeployVerified)
		require.False(t, out.ImageVerified)
		require.Empty(t, remote.calls)
	}
}
