//go:build linux || darwin

package e2e

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestAndroidLocalADB(t *testing.T) {
	home := t.TempDir()
	bin := filepath.Join(home, "adb")
	const stub = `#!/bin/sh
set -eu
test -z "${ANDROID_SERIAL:-}${ADB_SERVER_SOCKET:-}${ANDROID_ADB_SERVER_PORT:-}"
test "$1" = "-P" && test "$2" = 5501 || exit 86
shift 2
echo call >> "$HOME/calls"
if [ "$1" = devices ]; then
 printf 'List of devices attached\nTEST_ID device product:board model:Phone transport_id:7\nOTHER device model:Tablet\n'
 exit 0
fi
test "$1" = -s && test "$2" = TEST_ID || exit 87
shift 2
case "$1" in
 shell)
  if [ "$3" != "-n" ]; then
   test "$2" = -T
   case "$3" in *PRIVATE*) exit 88;; esac
   /bin/cat >"$HOME/request"
   case "$3" in *SshxUi*) ;; *) exit 89;; esac
   if /usr/bin/grep -aq '"action":"input"' "$HOME/request"; then
    /usr/bin/grep -aq '"value":"PRIVATE_INPUT"' "$HOME/request"
    echo '{"version":1,"bounds":[1,2,3,4]}'
   elif /usr/bin/grep -aq '"action":"wait"' "$HOME/request"; then
    echo '{"version":1,"attempts":3,"state":"gone","matches":0}'
   elif /usr/bin/grep -aq '"action":"ui"' "$HOME/request"; then
    echo '{"version":1,"nodes":[{"index":0,"parent":-1,"text":"PRIVATE_TREE"}]}'
   else
    echo '{"version":1,"error":"no_match"}'
   fi
   exit 0
  fi
  case "$4" in
   sh) printf 'PRIVATE_REPLY'; printf 'PRIVATE_DIAGNOSTIC' >&2; exit 7;;
   pidof) echo 111;;
   cmd) echo 'com.example.app/.MainActivity';;
   am) echo 'Status: ok';;
   test) exit 0;;
   *) printf 'M\nPhone\nboard\n15\n35\narm64-v8a\npatch\n';;
  esac;;
 install) test "$2" = -R; test "$(/bin/cat "$3")" = test; echo "$3" >"$HOME/apk-path"; echo Success; echo 'Install command complete in 30 ms';;
 exec-out) printf 'not a PNG';;
 pull) printf 'partial' >"$3";exit 8;;
 logcat) test "$4" = '--pid=111';echo PACKAGE_LOG;;
 *) exit 91;;
esac
`
	require.NoError(t, os.WriteFile(bin, []byte(stub), 0700)) // #nosec G306 -- executable test fixture in a private directory
	env := map[string]string{"PATH": home, "ANDROID_SERIAL": "OTHER", "ADB_SERVER_SOCKET": "tcp:example.com:5555", "ANDROID_ADB_SERVER_PORT": "1234", "SSHX_NO_AUDIT": "false"}
	run := func(kind string, args ...string) map[string]any {
		t.Helper()
		res := runSSHX(t, home, append([]string{"android", "--json"}, args...), env)
		var d map[string]any
		require.NoError(t, json.Unmarshal([]byte(res.stdout), &d), res.stderr+res.stdout)
		require.Equal(t, "sshx.android.v1", d["schema_version"])
		require.Equal(t, kind == "", res.exitCode == 0, res.stdout+res.stderr)
		if kind != "" {
			require.Equal(t, kind, d["error_kind"], res.stdout)
		}
		return d
	}
	add := run("", "add", "phone", "--adb-port=5501", "--serial=TEST_ID", "--dry-run")
	addHash := devicePlanFlag(t, add)
	preview := run("", "input", "--serial=TEST_ID", "--adb-port=5501", "--stdin", "--dry-run")
	assertDeviceLifecycle(t, preview, "skipped", "not_started", false, "unchanged", "not_performed", "disabled")
	require.NoFileExists(t, filepath.Join(home, "calls"))
	require.NoDirExists(t, filepath.Join(home, ".sshx", "audit"))
	run("config", "list", "--expect-plan=")
	run("config", "list", "--expect-plan=bad")
	run("config", "list", addHash, addHash)
	run("plan_mismatch", "add", "phone", "--adb-port=5501", "--serial=OTHER", addHash)
	run("plan_mismatch", "add", "phone", "--adb-port=5502", "--serial=TEST_ID", addHash)
	require.NoFileExists(t, filepath.Join(home, "calls"))
	run("", "add", "phone", "--adb-port=5501", "--serial=TEST_ID", addHash)
	calls := func() string {
		b, readErr := os.ReadFile(filepath.Join(home, "calls")) // #nosec G304 -- private test fixture.
		require.NoError(t, readErr)
		return string(b)
	}
	initial := calls()
	pipe := func(value, flag string, exit int) map[string]any {
		result := runSSHXBinaryWithStdin(t, testBinary, home, home, []string{"android", "input", "phone", "--json", "--id=PRIVATE_ID", "--stdin", flag}, env, strings.NewReader(value))
		require.Equal(t, exit, result.exitCode, result.stdout)
		require.NotContains(t, result.stdout, "PRIVATE_")
		var d map[string]any
		require.NoError(t, json.Unmarshal([]byte(result.stdout), &d))
		return d
	}
	planned := pipe("PRIVATE_INPUT", "--dry-run", 0)
	inputHash := devicePlanFlag(t, planned)
	denied := pipe("PRIVATE_OTHER", inputHash, 255)
	require.Equal(t, "plan_mismatch", denied["error_kind"])
	assertDeviceLifecycle(t, denied, "failed", "not_started", false, "unchanged", "not_performed", "written")
	run("plan_mismatch", "input", "phone", "--text=PRIVATE_INPUT", "--id=OTHER", inputHash)
	run("plan_mismatch", "input", "phone", "--text=PRIVATE_INPUT", "--id=PRIVATE_ID", "--package=com.example.app", inputHash)
	shellPlan := run("", "shell", "phone", "--dry-run", "--", "printf", "--expect-plan=literal")
	run("plan_mismatch", "shell", "phone", devicePlanFlag(t, shellPlan), "--", "printf", "--expect-plan=other")
	require.Equal(t, initial, calls())
	require.Equal(t, planned["plan_hash"], pipe("PRIVATE_INPUT", inputHash, 0)["plan_hash"])
	run("config", "info", "phone", "--adb-port=5050")
	missing := run("not_found", "info", "--serial=UNKNOWN", "--adb-port=5501")
	assertDeviceLifecycle(t, missing, "failed", "not_started", false, "unchanged", "not_performed", "written")
	require.Equal(t, float64(5501), run("", "info", "phone")["adb_port"])
	shell := run("adb_exit", "shell", "phone", "--", "printf PRIVATE_COMMAND")
	require.Equal(t, "PRIVATE_REPLY", shell["stdout"])
	require.Equal(t, "PRIVATE_DIAGNOSTIC", shell["stderr"])
	require.Equal(t, float64(7), shell["exit_code"])
	run("", "launch", "phone", "com.example.app")
	ui := run("", "ui", "phone", "--no-audit")
	require.Contains(t, ui, "ui")
	assertDeviceLifecycle(t, ui, "succeeded", "completed", true, "unchanged", "not_required", "disabled")
	wait := run("", "wait", "phone", "--state=gone", "--text=PRIVATE_QUERY")
	require.Contains(t, wait, "ui")
	assertDeviceLifecycle(t, wait, "succeeded", "completed", true, "unchanged", "passed", "written")
	require.NotEmpty(t, wait["postconditions"])
	invalid := run("protocol", "wait", "phone", "--state=enabled", "--id=PRIVATE_ID")
	require.Equal(t, false, invalid["verified"])
	require.NotContains(t, invalid, "ui")
	input := run("", "input", "phone", "--text=PRIVATE_INPUT", "--id=PRIVATE_ID")
	assertDeviceLifecycle(t, input, "succeeded", "completed", true, "unknown", "unsupported", "written")
	raw, marshalErr := json.Marshal(input)
	require.NoError(t, marshalErr)
	require.NotContains(t, string(raw), "PRIVATE_")
	guarded := run("no_match", "tap", "phone", "--desc=PRIVATE_DESC")
	assertDeviceLifecycle(t, guarded, "failed", "not_started", false, "unchanged", "not_performed", "written")
	failedAudit := run("", "info", "phone", "--audit-output="+bin)
	assertDeviceLifecycle(t, failedAudit, "succeeded", "completed", true, "unchanged", "not_required", "failed")
	require.Equal(t, float64(111), run("", "logcat", "phone", "--package=com.example.app")["pid"])
	require.NoError(t, os.WriteFile(filepath.Join(home, "sample.apk"), []byte("test"), 0600))
	apk := run("", "install", "phone", "sample.apk", "--dry-run")
	apkHash := devicePlanFlag(t, apk)
	initial = calls()
	run("plan_mismatch", "install", "phone", "sample.apk", "--replace", apkHash)
	require.NoError(t, os.WriteFile(filepath.Join(home, "sample.apk"), []byte("fake"), 0600))
	run("plan_mismatch", "install", "phone", "sample.apk", apkHash)
	require.Equal(t, initial, calls())
	require.NoError(t, os.WriteFile(filepath.Join(home, "sample.apk"), []byte("test"), 0600))
	run("", "install", "phone", "sample.apk", apkHash)
	saved, readErr := os.ReadFile(filepath.Join(home, "apk-path")) // #nosec G304 -- private test fixture.
	require.NoError(t, readErr)
	snapshot := strings.TrimSpace(string(saved))
	require.Equal(t, "sample.apk", filepath.Base(snapshot))
	require.NoFileExists(t, snapshot)
	run("protocol", "screenshot", "phone", "--output=screen.png")
	require.NoFileExists(t, filepath.Join(home, "screen.png"))
	run("adb_exit", "pull", "phone", "/data/local/tmp/check", "output")
	require.NoFileExists(t, filepath.Join(home, "output"))
	require.NoError(t, os.Remove(bin))
	run("", "info", "phone", "--dry-run")
	run("", "remove", "phone")
	files, err := filepath.Glob(filepath.Join(home, ".sshx", "audit", "*.jsonl"))
	require.NoError(t, err)
	require.NotEmpty(t, files)
	var audit strings.Builder
	for _, name := range files {
		data, readErr := os.ReadFile(name) // #nosec G304 -- isolated test audit
		require.NoError(t, readErr)
		audit.Write(data)
	}
	assertDeviceAudit(t, audit.String(), denied)
	assertDeviceAudit(t, audit.String(), wait)
	assertDeviceAudit(t, audit.String(), input)
	assertDeviceAudit(t, audit.String(), missing)
	require.NotContains(t, audit.String(), ui["execution_id"])
	require.Contains(t, audit.String(), `"android_name":"phone"`)
	require.Contains(t, audit.String(), `"remote_write":true`)
	require.NotContains(t, audit.String(), "TEST_ID")
	require.NotContains(t, audit.String(), "PRIVATE_")
}
