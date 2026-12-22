package e2e

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestConsoleOfflineAndAudit(t *testing.T) {
	home := t.TempDir()
	config := filepath.Join(home, ".sshx", "settings.json")
	require.NoError(t, os.MkdirAll(filepath.Dir(config), 0700))
	initial := []byte(`{"hosts":[{"name":"lab","host":"192.0.2.10"}],"consoles":[{"name":"board","port":{"path":"offline"},"baud":9600,"framing":"8E1"}]}`)
	require.NoError(t, os.WriteFile(config, initial, 0600))
	run := func(exit int, args ...string) map[string]any {
		t.Helper()
		result := runSSHX(t, home, append([]string{"console", "--json"}, args...), map[string]string{"SSHX_NO_AUDIT": "false"})
		require.Equal(t, exit, result.exitCode, result.stderr)
		require.Empty(t, result.stderr)
		require.NotContains(t, result.stdout, "TEST_PAYLOAD")
		var d map[string]any
		require.NoError(t, json.Unmarshal([]byte(result.stdout), &d))
		require.Equal(t, "sshx.console.v1", d["schema_version"])
		require.Equal(t, exit == 0, d["success"])
		require.Equal(t, false, d["opened"])
		return d
	}
	plan := run(0, "request", "board", "--send=TEST_PAYLOAD", "--until=OK", "--dry-run")
	require.Equal(t, float64(12), plan["planned_bytes"])
	run(0, "add", "other", "--serial=offline", "--dry-run")
	run(0, "remove", "board", "--dry-run")
	require.NoDirExists(t, filepath.Join(home, ".sshx", "audit"))
	read := func() []byte {
		b, err := os.ReadFile(config) // #nosec G304 -- temporary settings
		require.NoError(t, err)
		return b
	}
	require.Equal(t, initial, read())
	bad := run(255, "request", "missing", "--send=TEST_PAYLOAD", "--until=OK")
	require.Equal(t, "config", bad["error_kind"])
	run(255, "capture", "board", "--send=TEST_PAYLOAD")
	run(255, "add", "board", "--serial=offline")
	run(0, "remove", "board")
	require.JSONEq(t, `{"hosts":[{"name":"lab","host":"192.0.2.10"}]}`, string(read()))
	files, err := filepath.Glob(filepath.Join(home, ".sshx", "audit", "*.jsonl"))
	require.NoError(t, err)
	require.NotEmpty(t, files)
	var logs []byte
	for _, p := range files {
		b, readErr := os.ReadFile(p) // #nosec G304 -- temporary audit data
		require.NoError(t, readErr)
		logs = append(logs, b...)
	}
	require.Contains(t, string(logs), `"mode":"console"`)
	require.Contains(t, string(logs), `"action":"request"`)
	require.NotContains(t, string(logs), "TEST_PAYLOAD")
}
