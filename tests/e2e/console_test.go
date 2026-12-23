package e2e

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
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
	assertDeviceLifecycle(t, plan, "skipped", "not_started", false, "unchanged", "not_performed", "disabled")
	require.Equal(t, "mutation", plan["risk"])
	run(0, "add", "other", "--serial=offline", "--dry-run")
	remove := run(0, "remove", "board", "--dry-run")
	require.Equal(t, false, devicePreview(t, plan)["bindable"])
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
	expected := devicePlanFlag(t, plan)
	refused := run(255, "request", "board", "--send=TEST_PAYLOAD", "--until=OK", expected)
	require.Equal(t, "plan_unresolved", refused["error_kind"])
	require.Equal(t, "not_sent", refused["write_state"])
	require.Equal(t, "admission", refused["phase"])
	assertDeviceLifecycle(t, refused, "failed", "not_started", false, "unchanged", "not_performed", "written")
	require.Equal(t, "plan_mismatch", run(255, "remove", "board", expected)["error_kind"])
	require.Equal(t, initial, read())
	removed := run(0, "remove", "board", devicePlanFlag(t, remove))
	require.Equal(t, remove["plan_hash"], removed["plan_hash"])
	assertDeviceLifecycle(t, removed, "succeeded", "completed", true, "changed", "not_performed", "written")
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
	assertDeviceAudit(t, string(logs), refused)
	assertDeviceAudit(t, string(logs), removed)
	assertDeviceAudit(t, string(logs), bad)
	require.Contains(t, string(logs), `"mode":"console"`)
	require.Contains(t, string(logs), `"action":"request"`)
	require.NotContains(t, string(logs), "TEST_PAYLOAD")
}

func assertDeviceLifecycle(t *testing.T, d map[string]any, status, completion string, executed any, change, verification, audit string) {
	t.Helper()
	for key, want := range map[string]any{"status": status, "completion": completion, "executed": executed, "change_state": change, "verification": verification, "verified": verification == "passed", "audit_status": audit} {
		require.Contains(t, d, key)
		require.Equal(t, want, d[key], key)
	}
	for _, key := range []string{"execution_id", "phase", "risk", "effects", "started_at", "finished_at"} {
		require.NotEmpty(t, d[key], key)
	}
	require.Regexp(t, "^sha256:[a-f0-9]{64}$", d["execution_fingerprint"])
	require.Regexp(t, "^sha256:[a-f0-9]{64}$", d["plan_hash"])
	if d["dry_run"] == true {
		plan := devicePreview(t, d)
		require.Equal(t, "sshx.plan.v1", plan["schema_version"])
		for _, k := range []string{"plan_hash", "risk", "effects"} {
			require.Equal(t, d[k], plan[k])
		}
	} else {
		require.NotContains(t, d, "plan")
	}
}

func assertDeviceAudit(t *testing.T, logs string, result map[string]any) {
	t.Helper()
	matches := 0
	for _, line := range strings.Split(strings.TrimSpace(logs), "\n") {
		var event map[string]any
		require.NoError(t, json.Unmarshal([]byte(line), &event))
		if event["execution_id"] != result["execution_id"] {
			continue
		}
		matches++
		for _, key := range []string{"plan_hash", "execution_fingerprint", "effects", "risk", "completion", "phase", "executed", "change_state", "verification", "verified", "postconditions", "started_at", "finished_at"} {
			require.Equal(t, result[key], event[key], key)
		}
	}
	require.Equal(t, 1, matches)
}

func devicePreview(t *testing.T, result map[string]any) map[string]any {
	t.Helper()
	plan, ok := result["plan"].(map[string]any)
	require.True(t, ok)
	return plan
}

func devicePlanFlag(t *testing.T, result map[string]any) string {
	t.Helper()
	digest, ok := result["plan_hash"].(string)
	require.True(t, ok)
	require.Equal(t, digest, devicePreview(t, result)["plan_hash"])
	return "--expect-plan=" + digest
}
