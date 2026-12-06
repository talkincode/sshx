package e2e

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

// Drop the first outgoing SFTP response after the destination changes inode.
// The real SFTP server has already renamed the on-disk file at this point, but
// the client has not received a successful status for the publication.
type lostFilePublishAck struct {
	ssh.Channel
	path    string
	before  os.FileInfo
	dropped *atomic.Bool
}

func (ch *lostFilePublishAck) Write(response []byte) (int, error) {
	if !ch.dropped.Load() {
		current, err := os.Stat(ch.path)
		if err == nil && !os.SameFile(ch.before, current) && ch.dropped.CompareAndSwap(false, true) {
			_ = ch.Close() //nolint:errcheck // deliberate SFTP disconnect
			return 0, io.ErrClosedPipe
		}
	}
	return ch.Channel.Write(response)
}

type fileVerifyEvidence struct {
	ExecutionID string `json:"execution_id"`
	Completion  string `json:"completion"`
	ChangeState string `json:"change_state"`
	FileState   string `json:"file_state"`
	Digest      string `json:"observed_sha256"`
	ErrorKind   string `json:"error_kind"`
}

func runFileVerify(t *testing.T, home string, server *testSSHServer, knownHosts, path string, digests ...string) (cliResult, fileVerifyEvidence) {
	t.Helper()
	args := []string{"file", "verify", "-h=" + server.host, "-p=" + server.port, "-u=reader", "--no-key", "--known-hosts=" + knownHosts, "--path=" + filepath.ToSlash(path), "--json"}
	args = append(args, digests...)
	result := runSSHX(t, home, args, map[string]string{"SSH_PASSWORD": readerPassword, "SSHX_NO_AUDIT": "false"})
	var observed fileVerifyEvidence
	require.NoError(t, json.Unmarshal([]byte(result.stdout), &observed), result.stdout+result.stderr)
	require.Equal(t, "unchanged", observed.ChangeState, result.stdout)
	return result, observed
}

func TestFileVerifyAfterLostPublishAcknowledgement(t *testing.T) {
	const oldValue = "existing bytes\n"
	const newValue = "replacement bytes\n"
	for _, action := range []string{"apply", "upload"} {
		t.Run(action, func(t *testing.T) {
			root, err := filepath.EvalSymlinks(t.TempDir())
			require.NoError(t, err)
			path := filepath.Join(root, "service.conf")
			require.NoError(t, os.WriteFile(path, []byte(oldValue), 0o600))
			before, err := os.Stat(path)
			require.NoError(t, err)
			var dropped atomic.Bool
			signer := newHostSigner(t)
			server := startSSHServer(t, serverOptions{
				root: root, hostSigner: signer,
				wrapSFTP: func(channel ssh.Channel) io.ReadWriteCloser {
					return &lostFilePublishAck{Channel: channel, path: path, before: before, dropped: &dropped}
				},
			})
			home := t.TempDir()
			known := writeKnownHost(t, home, server, signer.PublicKey())
			local := filepath.Join(home, "replacement")
			require.NoError(t, os.WriteFile(local, []byte(newValue), 0o600))
			args := []string{"-h=" + server.host, "-p=" + server.port, "-u=operator", "--no-key", "--known-hosts=" + known, "--json"}
			if action == "apply" {
				args = append([]string{"apply"}, args...)
				args = append(args, "--path="+filepath.ToSlash(path), "--from="+local, "--backup-dir="+filepath.ToSlash(filepath.Join(root, "backups")))
			} else {
				args = append(args, "--upload="+local, "--to="+filepath.ToSlash(path))
			}
			attempt := runSSHX(t, home, args, map[string]string{"SSH_PASSWORD": operatorPassword, "SSHX_NO_AUDIT": "false"})
			require.True(t, dropped.Load(), "publish was not reached: %s %s", attempt.stdout, attempt.stderr)
			require.Equal(t, 255, attempt.exitCode, attempt.stdout)
			var original fileVerifyEvidence
			require.NoError(t, json.Unmarshal([]byte(attempt.stdout), &original), attempt.stdout)
			require.Equal(t, "unknown", original.Completion, attempt.stdout)
			require.Equal(t, "unknown", original.ChangeState, attempt.stdout)
			require.NotEmpty(t, original.ExecutionID)
			published, err := os.Stat(path)
			require.NoError(t, err)
			require.False(t, os.SameFile(before, published))
			filesBefore, err := os.ReadDir(root)
			require.NoError(t, err)

			// This fresh process has only a server-enforced read-only SFTP role.
			result, verified := runFileVerify(t, home, server, known, path, "--before-sha256="+sha256Hex([]byte(oldValue)), "--after-sha256="+sha256Hex([]byte(newValue)))
			require.Zero(t, result.exitCode, result.stdout+result.stderr)
			require.Equal(t, "new", verified.FileState)
			require.Equal(t, sha256Hex([]byte(newValue)), verified.Digest)
			require.NotEmpty(t, verified.ExecutionID)
			require.NotEqual(t, original.ExecutionID, verified.ExecutionID)
			actual, err := os.ReadFile(path) // #nosec G304 -- file belongs to this isolated SFTP server.
			require.NoError(t, err)
			require.Equal(t, newValue, string(actual))
			after, err := os.Stat(path)
			require.NoError(t, err)
			require.True(t, os.SameFile(published, after))
			require.Equal(t, published.ModTime(), after.ModTime())
			filesAfter, err := os.ReadDir(root)
			require.NoError(t, err)
			require.Equal(t, filesBefore, filesAfter)

			query := runSSHX(t, home, []string{"audit", "query", "--json"}, nil)
			require.Zero(t, query.exitCode, query.stderr)
			var history struct {
				Events []struct {
					fileVerifyEvidence
					Action string `json:"action"`
					File   *struct {
						State    string `json:"file_state"`
						Before   string `json:"before_sha256"`
						Expected string `json:"expected_sha256"`
						Observed string `json:"observed_sha256"`
					} `json:"file_verify"`
				} `json:"events"`
			}
			require.NoError(t, json.Unmarshal([]byte(query.stdout), &history))
			completions := map[string]string{}
			require.Len(t, history.Events, 2)
			for _, event := range history.Events {
				completions[event.ExecutionID] = event.Completion
				if event.ExecutionID == verified.ExecutionID {
					require.Equal(t, "file-verify", event.Action)
					require.NotNil(t, event.File)
					require.Equal(t, "new", event.File.State)
					require.Equal(t, sha256Hex([]byte(oldValue)), event.File.Before)
					require.Equal(t, verified.Digest, event.File.Expected)
					require.Equal(t, verified.Digest, event.File.Observed)
				} else {
					require.Nil(t, event.File)
				}
			}
			require.Equal(t, map[string]string{original.ExecutionID: "unknown", verified.ExecutionID: "completed"}, completions)
		})
	}
}

func TestFileVerifyStates(t *testing.T) {
	signer := newHostSigner(t)
	server := startSSHServer(t, serverOptions{hostSigner: signer, sftpReadOnly: true})
	root, err := filepath.EvalSymlinks(server.root)
	require.NoError(t, err)
	home := t.TempDir()
	known := writeKnownHost(t, home, server, signer.PublicKey())
	for _, tc := range []struct {
		name, contents, state, kind string
		exit                        int
	}{
		{"old", "release-A", "old", "verification_failed", 255},
		{"new", "release-B", "new", "", 0},
		{"diverged", "release-C", "diverged", "verification_failed", 255},
		{"missing", "", "unreadable", "not_found", 255},
		{"directory", "", "unreadable", "not_regular", 255},
		{"symlink", "", "unreadable", "not_regular", 255},
		{"unreadable_mode", "", "unreadable", "permission_denied", 255},
		{"snapshot", "digest snapshot", "observed", "", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(root, tc.name)
			switch tc.name {
			case "directory":
				require.NoError(t, os.Mkdir(path, 0o700))
			case "symlink":
				target := filepath.Join(root, "link-target")
				require.NoError(t, os.WriteFile(target, []byte("release-B"), 0o600))
				require.NoError(t, os.Symlink(target, path))
			case "unreadable_mode":
				require.NoError(t, os.WriteFile(path, []byte("release-B"), 0))
				if _, readErr := os.ReadFile(path); !os.IsPermission(readErr) { // #nosec G304 -- private SFTP fixture.
					t.Skip("fixture OS identity can read mode 000; cannot verify native permission denial")
				}
			case "missing":
			default:
				require.NoError(t, os.WriteFile(path, []byte(tc.contents), 0o600))
			}
			var digests []string
			if tc.name != "snapshot" {
				digests = []string{"--before-sha256=" + sha256Hex([]byte("release-A")), "--after-sha256=" + sha256Hex([]byte("release-B"))}
			}
			result, observation := runFileVerify(t, home, server, known, path, digests...)
			require.Equal(t, tc.exit, result.exitCode, result.stdout+result.stderr)
			require.Equal(t, tc.state, observation.FileState, result.stdout)
			require.Equal(t, tc.kind, observation.ErrorKind)
			if tc.state == "unreadable" {
				require.Empty(t, observation.Digest)
			} else {
				require.Equal(t, sha256Hex([]byte(tc.contents)), observation.Digest)
			}
		})
	}
}
