package e2e

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

func TestDockerPushChecksPinsAcrossImageStores(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fixture Docker CLI uses a POSIX shell")
	}
	const image = "fixture/web:v1"
	const imageManifest = "application/vnd.oci.image.manifest.v1+json"
	const imageIndex = "application/vnd.oci.image.index.v1+json"
	configID := "sha256:" + strings.Repeat("a", 64)
	manifest := fmt.Sprintf(`{"schemaVersion":2,"mediaType":%q,"config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":%q,"size":123},"layers":[]}`, imageManifest, configID)
	manifestHash := fmt.Sprintf("%x", sha256.Sum256([]byte(manifest)))
	manifestID := "sha256:" + manifestHash

	var deniedCommands atomic.Int32
	remoteCommands := privateShellServerOptions(t, func(ch ssh.Channel, command, _ string) {
		var response string
		switch {
		case strings.Contains(command, "docker version --format"):
			response = "linux/amd64\n"
		case strings.HasPrefix(command, "docker image inspect --format ") && strings.HasSuffix(command, " '"+image+"'"):
			response = fmt.Sprintf("{\"id\":%q,\"descriptor\":null}\n", configID)
		case strings.HasPrefix(command, "docker info --format "):
			response = "{\"driver\":\"overlay2\",\"status\":[]}\n"
		default:
			deniedCommands.Add(1)
			sendExitStatus(ch, 13)
			return
		}
		if _, err := ch.Write([]byte(response)); err != nil {
			t.Errorf("write fake Docker response: %v", err)
			return
		}
		sendExitStatus(ch, 0)
	})
	server := startSSHServer(t, remoteCommands)
	bin := t.TempDir()
	archiveFile := filepath.Join(bin, "image.tar")
	var archive bytes.Buffer
	tarWriter := tar.NewWriter(&archive)
	require.NoError(t, tarWriter.WriteHeader(&tar.Header{Name: "blobs/sha256/" + manifestHash, Size: int64(len(manifest)), Mode: 0o600}))
	_, err := tarWriter.Write([]byte(manifest))
	require.NoError(t, err)
	require.NoError(t, tarWriter.Close())
	require.NoError(t, os.WriteFile(archiveFile, archive.Bytes(), 0o600))
	const fakeDocker = `#!/bin/sh
case "$1 $2" in
'image inspect') test "$5" = 'fixture/web:v1' || exit 17; printf '%s\n' "$FIXTURE_DOCKER_INSPECT" ;;
'info --format') printf '%s\n' '{"driver":"overlay2","status":[]}' ;;
'image save') test "$3" = "$FIXTURE_DOCKER_MANIFEST_ID" || exit 17; exec /bin/cat "$FIXTURE_DOCKER_ARCHIVE" ;;
*) exit 17 ;;
esac
`
	require.NoError(t, os.WriteFile(filepath.Join(bin, "docker"), []byte(fakeDocker), 0o700)) //nolint:gosec // fixture CLI must be executable in the test's private directory.

	classic := fmt.Sprintf(`{"os":"linux","architecture":"amd64","id":%q,"descriptor":null}`, configID)
	oci := fmt.Sprintf(`{"os":"linux","architecture":"amd64","id":%q,"descriptor":{"digest":%q,"mediaType":%q,"size":%d}}`, manifestID, manifestID, imageManifest, len(manifest))
	index := strings.Replace(oci, imageManifest, imageIndex, 1)
	for _, tc := range []struct{ name, inspect, pin, wantError string }{
		{"classic config pin", classic, configID, ""},
		{"OCI config pin", oci, configID, ""},
		{"OCI manifest pin", oci, manifestID, ""},
		{"wrong pin", oci, "sha256:" + strings.Repeat("f", 64), "resolves to config ID"},
		{"index even with matching pin", index, manifestID, "--provenance=false --sbom=false"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			connectionsBefore := server.connections.Load()
			result := runSSHX(t, t.TempDir(), []string{
				"docker", "push", image, "--image-id=" + tc.pin, "-h=" + server.host, "-p=" + server.port,
				"-u=operator", "--no-key", "--accept-unknown-host", "--json",
			}, map[string]string{
				"PATH": bin, "SSH_PASSWORD": remoteCommands.operatorPassword, "FIXTURE_DOCKER_INSPECT": tc.inspect,
				"FIXTURE_DOCKER_MANIFEST_ID": manifestID, "FIXTURE_DOCKER_ARCHIVE": archiveFile,
			})
			var evidence struct {
				Phase        string `json:"phase"`
				ErrorKind    string `json:"error_kind"`
				ErrorMessage string `json:"error"`
				Verified     bool   `json:"verified"`
				Docker       struct {
					Pin     string `json:"expected_image_id"`
					Outcome *struct {
						ImageID   string `json:"image_id"`
						Skipped   bool   `json:"transfer_skipped"`
						Attempted bool   `json:"mutation_attempted"`
					} `json:"outcome"`
				} `json:"docker"`
			}
			require.NoError(t, json.Unmarshal([]byte(result.stdout), &evidence), result.stdout+result.stderr)
			require.Equal(t, tc.pin, evidence.Docker.Pin)
			if tc.wantError != "" {
				require.NotZero(t, result.exitCode, result.stdout)
				require.Equal(t, "precondition", evidence.ErrorKind, result.stdout)
				require.Equal(t, "inspect_local_image", evidence.Phase, result.stdout)
				require.Contains(t, evidence.ErrorMessage, tc.wantError)
				require.Nil(t, evidence.Docker.Outcome)
				require.Equal(t, connectionsBefore, server.connections.Load(), "local admission failure must not connect")
				return
			}
			require.Zero(t, result.exitCode, result.stdout+result.stderr)
			require.True(t, evidence.Verified)
			require.NotNil(t, evidence.Docker.Outcome)
			require.Equal(t, configID, evidence.Docker.Outcome.ImageID)
			require.True(t, evidence.Docker.Outcome.Skipped)
			require.False(t, evidence.Docker.Outcome.Attempted)
		})
	}
	require.Zero(t, deniedCommands.Load(), "fixture never runs Docker or mutates a remote target")
}
