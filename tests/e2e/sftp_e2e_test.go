package e2e

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

func TestCLISFTPWorkflowCoversWriteReadRemoveAndPermissionFailure(t *testing.T) {
	server := startSSHServer(t, serverOptions{})
	operatorHome := t.TempDir()
	localSource := filepath.Join(operatorHome, "local.txt")
	require.NoError(t, os.WriteFile(localSource, []byte("sftp-payload\n"), 0o600))
	operatorBase := []string{
		"-h=" + server.host,
		"-p=" + server.port,
		"-u=operator",
		"--no-key",
	}
	operatorEnv := map[string]string{"SSH_PASSWORD": operatorPassword}

	upload := runSSHX(t, operatorHome, append(append([]string{}, operatorBase...),
		"--accept-unknown-host", "--upload="+localSource, "--to=uploaded.txt"), operatorEnv)
	require.Equal(t, 0, upload.exitCode, upload.stderr)
	remoteContent, err := os.ReadFile(filepath.Join(server.root, "uploaded.txt"))
	require.NoError(t, err)
	assert.Equal(t, "sftp-payload\n", string(remoteContent))

	listing := runSSHX(t, operatorHome, append(append([]string{}, operatorBase...), "--list=."), operatorEnv)
	require.Equal(t, 0, listing.exitCode, listing.stderr)
	assert.Contains(t, listing.stdout, "uploaded.txt")

	localDownload := filepath.Join(operatorHome, "downloaded.txt")
	download := runSSHX(t, operatorHome, append(append([]string{}, operatorBase...),
		"--download=uploaded.txt", "--to="+localDownload), operatorEnv)
	require.Equal(t, 0, download.exitCode, download.stderr)
	downloaded, err := os.ReadFile(localDownload) // #nosec G304 -- path is inside this test's temporary HOME.
	require.NoError(t, err)
	assert.Equal(t, "sftp-payload\n", string(downloaded))

	mkdir := runSSHX(t, operatorHome, append(append([]string{}, operatorBase...), "--mkdir=nested/dir"), operatorEnv)
	require.Equal(t, 0, mkdir.exitCode, mkdir.stderr)
	info, err := os.Stat(filepath.Join(server.root, "nested", "dir"))
	require.NoError(t, err)
	assert.True(t, info.IsDir())

	removeDir := runSSHX(t, operatorHome, append(append([]string{}, operatorBase...), "--rm=nested"), operatorEnv)
	require.Equal(t, 0, removeDir.exitCode, removeDir.stderr)
	_, err = os.Stat(filepath.Join(server.root, "nested"))
	assert.ErrorIs(t, err, os.ErrNotExist)

	readerHome := t.TempDir()
	readerBase := []string{
		"-h=" + server.host,
		"-p=" + server.port,
		"-u=reader",
		"--no-key",
	}
	readerEnv := map[string]string{"SSH_PASSWORD": readerPassword}
	readerDownload := filepath.Join(readerHome, "reader-copy.txt")
	readAllowed := runSSHX(t, readerHome, append(append([]string{}, readerBase...),
		"--accept-unknown-host", "--download=uploaded.txt", "--to="+readerDownload), readerEnv)
	require.Equal(t, 0, readAllowed.exitCode, readAllowed.stderr)

	readerSource := filepath.Join(readerHome, "forbidden.txt")
	require.NoError(t, os.WriteFile(readerSource, []byte("must-not-land"), 0o600))
	writeDenied := runSSHX(t, readerHome, append(append([]string{}, readerBase...),
		"--upload="+readerSource, "--to=forbidden.txt"), readerEnv)
	require.Equal(t, 255, writeDenied.exitCode)
	assert.Contains(t, writeDenied.stderr, "permission denied")
	_, err = os.Stat(filepath.Join(server.root, "forbidden.txt"))
	assert.ErrorIs(t, err, os.ErrNotExist, "failed upload must not leave a destination file")
}

func TestCLIServerToServerTransferCoversSuccessFailureAndRecovery(t *testing.T) {
	source := startSSHServer(t, serverOptions{})
	destination := startSSHServer(t, serverOptions{})
	locked := startSSHServer(t, serverOptions{sftpReadOnly: true})
	require.NoError(t, os.WriteFile(filepath.Join(source.root, "payload.txt"), []byte("streamed-between-hosts\n"), 0o600))

	home := t.TempDir()
	writeNamedHosts(t, home, map[string]*testSSHServer{
		"source": source,
		"dest":   destination,
		"locked": locked,
	})
	env := map[string]string{"SSH_PASSWORD": operatorPassword}

	success := runSSHX(t, home, []string{
		"--transfer=source:payload.txt",
		"--to=dest:received.txt",
		"--no-key",
		"--accept-unknown-host",
	}, env)
	require.Equal(t, 0, success.exitCode, success.stderr)
	content, err := os.ReadFile(filepath.Join(destination.root, "received.txt"))
	require.NoError(t, err)
	assert.Equal(t, "streamed-between-hosts\n", string(content))

	failed := runSSHX(t, home, []string{
		"--transfer=source:payload.txt",
		"--to=locked:partial.txt",
		"--no-key",
		"--accept-unknown-host",
	}, env)
	require.Equal(t, 255, failed.exitCode)
	assert.Contains(t, failed.stderr, "permission denied")
	_, err = os.Stat(filepath.Join(locked.root, "partial.txt"))
	assert.ErrorIs(t, err, os.ErrNotExist, "failed transfer must not leave a destination file")

	recovered := runSSHX(t, home, []string{
		"--transfer=source:payload.txt",
		"--to=dest:recovered.txt",
		"--no-key",
	}, env)
	require.Equal(t, 0, recovered.exitCode, recovered.stderr)
	recoveredContent, err := os.ReadFile(filepath.Join(destination.root, "recovered.txt"))
	require.NoError(t, err)
	assert.Equal(t, "streamed-between-hosts\n", string(recoveredContent))
}

type slowRelaySource struct {
	ssh.Channel
	once sync.Once
}

func (s *slowRelaySource) Read(packet []byte) (int, error) {
	n, err := s.Channel.Read(packet)
	// pkg/sftp reads the four-byte packet length first. Delay the first
	// SSH_FXP_READ body so timing includes actual file I/O, not session setup.
	const sftpReadPacket = 5
	if n > 0 && len(packet) > 4 && packet[0] == sftpReadPacket {
		s.once.Do(func() { time.Sleep(3100 * time.Millisecond) })
	}
	return n, err
}

func TestCLIServerToServerTransferProgressKeepsJSONAndAuditSeparate(t *testing.T) {
	source := startSSHServer(t, serverOptions{wrapSFTP: func(channel ssh.Channel) io.ReadWriteCloser {
		return &slowRelaySource{Channel: channel}
	}})
	destination := startSSHServer(t, serverOptions{})
	const payload = "relay progress fixture\n"
	require.NoError(t, os.WriteFile(filepath.Join(source.root, "payload.txt"), []byte(payload), 0o600))
	for _, name := range []string{"progress", "quiet"} {
		t.Run(name, func(t *testing.T) {
			home := t.TempDir()
			writeNamedHosts(t, home, map[string]*testSSHServer{"source": source, "dest": destination})
			env := map[string]string{"SSH_PASSWORD": operatorPassword, "SSHX_NO_AUDIT": "false"}
			args := []string{"--transfer=source:payload.txt", "--to=dest:nested/" + name + ".txt",
				"--json", "--no-key", "--accept-unknown-host", "--timeout=1s", "--host-timeout=10s"}
			if name == "quiet" {
				args = append(args, "--quiet")
			}
			got := runSSHX(t, home, args, env)
			require.Zero(t, got.exitCode, got.stdout+got.stderr)
			var doc map[string]any
			require.NoError(t, json.Unmarshal([]byte(got.stdout), &doc), got.stdout)
			require.Equal(t, "sshx.result.v1", doc["schema_version"])
			require.Equal(t, "completed", doc["completion"])
			require.Equal(t, true, doc["verified"])
			require.Equal(t, float64(len(payload)), doc["bytes_transferred"])
			require.Equal(t, "written", doc["audit_status"])
			if name == "quiet" {
				require.Empty(t, got.stderr)
			} else {
				require.Contains(t, got.stderr, "sshx: SFTP relay 23/23 bytes")
				require.Contains(t, got.stderr, "sshx: SFTP publish (23 bytes)")
				require.Contains(t, got.stderr, "sshx: SFTP verify (23 bytes)")
			}
			query := runSSHX(t, home, []string{"audit", "query", "--json"}, nil)
			require.Zero(t, query.exitCode, query.stderr)
			var audit struct {
				Events []map[string]any `json:"events"`
			}
			require.NoError(t, json.Unmarshal([]byte(query.stdout), &audit))
			require.Len(t, audit.Events, 1)
			require.Equal(t, doc["execution_id"], audit.Events[0]["execution_id"])
			require.NotEmpty(t, doc["execution_fingerprint"])
			require.Equal(t, doc["execution_fingerprint"], audit.Events[0]["execution_fingerprint"])
			require.NotContains(t, query.stdout, "SFTP relay")
		})
	}
}

func TestCLIServerToServerTransferPreservesExistingFileWithoutAtomicRename(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("SFTP ownership/permission fixture needs POSIX metadata")
	}
	if testing.Short() {
		t.Skip("skipping compiled-binary E2E in short mode")
	}
	require.NoError(t, sftp.SetSFTPExtensions())
	t.Cleanup(func() {
		require.NoError(t, sftp.SetSFTPExtensions("hardlink@openssh.com", "posix-rename@openssh.com", "statvfs@openssh.com"))
	})
	source := startSSHServer(t, serverOptions{})
	destination := startSSHServer(t, serverOptions{})
	require.NoError(t, os.WriteFile(filepath.Join(source.root, "payload.txt"), []byte("new data"), 0o600))
	target := filepath.Join(destination.root, "target.txt")
	require.NoError(t, os.WriteFile(target, []byte("original data"), 0o600))
	before, err := os.Stat(target)
	require.NoError(t, err)

	home := t.TempDir()
	writeNamedHosts(t, home, map[string]*testSSHServer{"source": source, "dest": destination})
	got := runSSHX(t, home, []string{"--transfer=source:payload.txt", "--to=dest:target.txt", "--json",
		"--no-key", "--accept-unknown-host"}, map[string]string{"SSH_PASSWORD": operatorPassword})
	require.Equal(t, 255, got.exitCode, got.stdout+got.stderr)
	var result map[string]any
	require.NoError(t, json.Unmarshal([]byte(got.stdout), &result))
	require.Equal(t, "remote_io", result["error_kind"])
	require.Equal(t, "not_started", result["completion"])
	require.Equal(t, "unchanged", result["change_state"])
	require.Contains(t, result["error"], "existing destination preserved")
	require.NotContains(t, result["error"], "--allow-non-atomic", "the flag is not accepted for relay")
	after, err := os.Stat(target)
	require.NoError(t, err)
	require.True(t, os.SameFile(before, after))
	content, err := os.ReadFile(target) // #nosec G304 -- isolated fixture path
	require.NoError(t, err)
	require.Equal(t, "original data", string(content))
	entries, err := os.ReadDir(destination.root)
	require.NoError(t, err)
	require.Len(t, entries, 1, "refusal must not leave a stage or move the original aside")
}

func writeNamedHosts(t *testing.T, home string, servers map[string]*testSSHServer) {
	t.Helper()
	type host struct {
		Name string `json:"name"`
		Host string `json:"host"`
		Port string `json:"port"`
		User string `json:"user"`
	}
	type settings struct {
		Hosts []host `json:"hosts"`
	}

	fixture := settings{Hosts: make([]host, 0, len(servers))}
	for name, server := range servers {
		fixture.Hosts = append(fixture.Hosts, host{Name: name, Host: server.host, Port: server.port, User: "operator"})
	}
	data, err := json.Marshal(fixture)
	require.NoError(t, err)
	dir := filepath.Join(home, ".sshx")
	require.NoError(t, os.MkdirAll(dir, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "settings.json"), data, 0o600))
}
