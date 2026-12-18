package e2e

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

// Exercise the compiled CLI against real shells. Unlike the historical SSH
// fixture, sudo is allowed not to consume stdin (NOPASSWD/cached/root).
func TestSudoInputBoundary(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX sudo/shell input boundary")
	}
	for _, mode := range []string{"password", "cached", "echo"} {
		t.Run(mode, func(t *testing.T) {
			root := t.TempDir()
			bin := filepath.Join(root, "bin")
			require.NoError(t, os.Mkdir(bin, 0700))
			shim := `#!/bin/sh
prompt=
interactive=1
while [ "$#" -gt 0 ]; do
 case "$1" in
  -S) shift;;
  -n) interactive=0; shift;;
  -p) prompt=$2; shift 2;;
  --) shift; break;;
  *) break;;
 esac
done
if [ "$interactive" = 1 ] && [ "$FIXTURE_MODE" != cached ]; then
  printf '%s' "$prompt" >&2
  IFS= read -r password || exit 1
  [ "$password" = SSHX_PRIVATE_CANARY ] || exit 1
  if [ "$FIXTURE_MODE" = echo ]; then
    printf 'fixture auth echo: %s\n' "$password" >&2
  fi
fi
export FIXTURE_ELEVATED=yes
exec "$@"
`
			require.NoError(t, os.WriteFile(filepath.Join(bin, "sudo"), []byte(shim), 0700)) // #nosec G306 -- executable isolated fixture
			server := startSSHServer(t, serverOptions{root: root, execHandler: func(ch ssh.Channel, command, _ string) {
				cmd := exec.Command("/bin/sh", "-c", command) // #nosec G204 -- isolated fixture commands only.
				cmd.Dir = root
				cmd.Env = []string{"PATH=" + bin + ":/usr/bin:/bin", "FIXTURE_MODE=" + mode}
				cmd.Stdin = ch
				cmd.Stdout = ch
				cmd.Stderr = ch.Stderr()
				code := uint32(0)
				if err := cmd.Run(); err != nil {
					code = 1
				}
				sendExitStatus(ch, code)
			}})
			home := t.TempDir()
			env := map[string]string{"SSHX_E2E_KEYRING_FILE": filepath.Join(home, "keyring.json"), "SSH_PASSWORD": operatorPassword}
			set := runSSHXWithTestKeyring(t, home, []string{"--password-set=fixture:SSHX_PRIVATE_CANARY", "--no-audit"}, env)
			require.Equal(t, 0, set.exitCode, set.stderr)
			script := filepath.Join(home, "script.sh")
			require.NoError(t, os.WriteFile(script, []byte("#!/bin/sh\nprintf '<%s>|<%s>\\n' \"$1\" \"$2\"\n"), 0600))
			args := []string{"run", "--address=" + server.host, "-p=" + server.port, "-u=operator", "--no-key", "--accept-unknown-host", "--bypass-reason=isolated-fixture", "-pk=fixture", "--sudo", "--script-file=" + script, "--timeout=3s", "--json"}
			if mode == "cached" {
				// The host accepts sudo without touching the missing key.
				args[7] = "-pk=missing-sudo-entry"
			}
			args = append(args, "--script-arg=a'b c", "--script-arg=")
			result := runSSHXWithTestKeyring(t, home, args, env)
			require.Equal(t, 0, result.exitCode, "stdout=%s stderr=%s", result.stdout, result.stderr)
			assert.Contains(t, result.stdout, "<a'b c>|<>")
			assert.NotContains(t, result.stdout, "SSHX_PRIVATE_CANARY")
			assert.NotContains(t, result.stderr, "SSHX_PRIVATE_CANARY")
			if mode == "echo" {
				assert.Contains(t, result.stdout, "fixture auth echo: <redacted>")
			}
			stdinArgs := append(append([]string(nil), args[:9]...), "--script-stdin", "--timeout=3s", "--json")
			input := strings.NewReader("printf 'script-stdin-accepted:%s\\n' \"$FIXTURE_ELEVATED\"\n")
			result = runSSHXBinaryWithStdin(t, testKeyringBinary, home, home, stdinArgs, env, input)
			require.Zero(t, result.exitCode, "%s / %s", result.stdout, result.stderr)
			assert.Contains(t, result.stdout, "script-stdin-accepted:yes")
			assert.NotContains(t, result.stdout+result.stderr, "SSHX_PRIVATE_CANARY")

			// The --sudo command path, not just its JSON effects, must use
			// the privileged context for the entire compound command.
			command := `printf '%s\n' "$FIXTURE_ELEVATED"; printf '%s\n' "$FIXTURE_ELEVATED"`
			result = runSSHXWithTestKeyring(t, home, append(append([]string(nil), stdinArgs[:9]...), "--json", "--", command), env)
			require.Zero(t, result.exitCode, "%s / %s", result.stdout, result.stderr)
			var doc map[string]any
			require.NoError(t, json.Unmarshal([]byte(result.stdout), &doc))
			assert.Equal(t, "yes\nyes\n", doc["stdout"])
			assert.NotContains(t, result.stdout+result.stderr, "SSHX_PRIVATE_CANARY")
			// A stdin-reading child must receive EOF, not an unsolicited credential.
			result = runSSHXWithTestKeyring(t, home, []string{"-h=" + server.host, "-p=" + server.port, "-u=operator", "--no-key", "-pk=fixture", "--timeout=3s", "--json", "sudo cat"}, env)
			require.Equal(t, 0, result.exitCode, "stdout=%s stderr=%s", result.stdout, result.stderr)
			assert.NotContains(t, result.stdout, "SSHX_PRIVATE_CANARY")

			data := filepath.Join(home, "data.bin")
			require.NoError(t, os.WriteFile(data, []byte("command-stdin-canary\n"), 0600))
			commandArgs := []string{"run", "--address=" + server.host, "-p=" + server.port,
				"-u=operator", "--no-key", "-pk=fixture", "--stdin-file=" + data, "--timeout=3s", "--json"}
			result = runSSHXWithTestKeyring(t, home, append(commandArgs, "--", "sudo cat"), env)
			require.Equal(t, 0, result.exitCode, "stdout=%s stderr=%s", result.stdout, result.stderr)
			assert.Contains(t, result.stdout, "command-stdin-canary")
			assert.NotContains(t, result.stdout, "SSHX_PRIVATE_CANARY")
			redirected, err := os.Open(data) // #nosec G304 -- opened test fixture created above.
			require.NoError(t, err)
			noInputFlag := []string{"run", "--address=" + server.host, "-p=" + server.port,
				"-u=operator", "--no-key", "--timeout=3s", "--json", "--", "cat"}
			result = runSSHXBinaryWithStdin(t, testKeyringBinary, home, home, noInputFlag, env, redirected)
			require.NoError(t, redirected.Close())
			require.Zero(t, result.exitCode, "%s", result.stdout)
			assert.Contains(t, result.stdout, "command-stdin-canary")

			result = runSSHXWithTestKeyring(t, home, append(commandArgs, "--", "sudo cat 2>&1"), env)
			if mode != "cached" {
				require.NotZero(t, result.exitCode)
				assert.Contains(t, result.stdout, "sudo prompt reached stdout")
			} else {
				require.Zero(t, result.exitCode, "%s", result.stdout)
				assert.Contains(t, result.stdout, "command-stdin-canary")
			}
			assert.NotContains(t, result.stdout, "SSHX_SUDO_")
			assert.NotContains(t, result.stderr, "SSHX_SUDO_")

			// -n must remain a literal sudo invocation even when the key is
			// configured and the ordinary path would require authentication.
			result = runSSHXWithTestKeyring(t, home, []string{"-h=" + server.host, "-p=" + server.port, "-u=operator", "--no-key", "-pk=fixture", "--timeout=3s", "--json", "sudo -n true"}, env)
			require.Zero(t, result.exitCode, "%s / %s", result.stdout, result.stderr)
		})
	}
}
