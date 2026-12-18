package e2e

import (
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

func TestContractGoldenJSONNotices(t *testing.T) {
	const nestedSudo = "cd /tmp && sudo id"
	signer := newHostSigner(t)
	server := startSSHServer(t, serverOptions{
		hostSigner: signer,
		execHandler: func(ch ssh.Channel, command, _ string) {
			if command == nestedSudo {
				_, _ = io.WriteString(ch.Stderr(), "sudo: a password is required\n") //nolint:errcheck // fixture response
				sendExitStatus(ch, 1)
				return
			}
			_, _ = io.WriteString(ch, "fixture stdout\n")          //nolint:errcheck // fixture response
			_, _ = io.WriteString(ch.Stderr(), "fixture stderr\n") //nolint:errcheck // fixture response
			sendExitStatus(ch, 0)
		},
	})
	home := t.TempDir()
	trust := filepath.Join(home, "known_hosts")
	require.NoError(t, os.WriteFile(trust, []byte(knownhosts.Line([]string{net.JoinHostPort(server.host, server.port)}, signer.PublicKey())+"\n"), 0o600))
	badAuditPath := filepath.Join(home, "audit-is-a-file")
	require.NoError(t, os.WriteFile(badAuditPath, nil, 0o600))
	common := []string{"--port=" + server.port, "--user=operator", "--password-only", "--known-hosts=" + trust, "--json"}
	for _, mode := range []struct {
		name, quiet string
		prefix      []string
	}{
		{"compat", "--quiet", []string{"--host=" + server.host}},
		{"run", "--no-notices", []string{"run", "--address=" + server.host}},
	} {
		t.Run(mode.name, func(t *testing.T) {
			base := append(append([]string{}, mode.prefix...), common...)
			invoke := func(t *testing.T, option, command string, flags ...string) cliResult {
				t.Helper()
				args := append(append([]string{}, base...), flags...)
				if option != "" {
					args = append(args, option)
				}
				return runSSHX(t, home, append(args, "--", command), map[string]string{
					"SSH_PASSWORD": operatorPassword, "SSHX_LOG_LEVEL": "info", "SSHX_NO_AUDIT": "false",
				})
			}
			t.Run("audit-write-failure", func(t *testing.T) {
				loud := invoke(t, "", "probe", "--audit-output="+badAuditPath)
				quiet := invoke(t, mode.quiet, "probe", "--audit-output="+badAuditPath)
				assert.Contains(t, loud.stderr, "failed to write audit event")
				assert.Equal(t, 1, strings.Count(loud.stderr, "sshx: warning:"), loud.stderr)
				assert.Empty(t, quiet.stderr, "quiet suppresses human audit notices, not the outcome")
				for _, got := range []cliResult{loud, quiet} {
					require.Zero(t, got.exitCode, got.stdout+got.stderr)
					doc := requireContractObject(t, decodeGoldenDocument(t, got.stdout))
					assert.Equal(t, true, doc["success"])
					assert.Equal(t, true, doc["executed"])
					assert.Equal(t, "completed", doc["completion"])
					assert.Equal(t, "failed", doc["audit_status"])
					assert.Equal(t, "fixture stdout\n", doc["stdout"])
					assert.Equal(t, "fixture stderr\n", doc["stderr"])
				}
			})
			t.Run("audit-written", func(t *testing.T) {
				auditPath := t.TempDir()
				got := invoke(t, mode.quiet, "probe", "--audit-output="+auditPath)
				require.Zero(t, got.exitCode, got.stdout+got.stderr)
				assert.Empty(t, got.stderr)
				doc := requireContractObject(t, decodeGoldenDocument(t, got.stdout))
				assert.Equal(t, "written", doc["audit_status"])
				id, ok := doc["execution_id"].(string)
				require.True(t, ok)
				require.NotEmpty(t, id)
				query := runSSHX(t, home, []string{"audit", "query", "--audit-output=" + auditPath, "--execution-id=" + id, "--json"}, nil)
				require.Zero(t, query.exitCode, query.stdout+query.stderr)
				events, ok := requireContractObject(t, decodeGoldenDocument(t, query.stdout))["events"].([]any)
				require.True(t, ok)
				require.Len(t, events, 1)
				event := requireContractObject(t, events[0])
				require.NotEmpty(t, doc["execution_fingerprint"])
				assert.Equal(t, doc["execution_fingerprint"], event["execution_fingerprint"])
				assert.NotContains(t, query.stdout, "fixture stdout")
				assert.NotContains(t, query.stdout, "fixture stderr")
			})
			t.Run("nested-sudo-refusal", func(t *testing.T) {
				loud := invoke(t, "", nestedSudo, "--no-audit")
				quiet := invoke(t, mode.quiet, nestedSudo, "--no-audit")
				assert.Contains(t, loud.stderr, "sudo is not the first token")
				assert.Empty(t, quiet.stderr)
				for _, got := range []cliResult{loud, quiet} {
					require.Equal(t, 1, got.exitCode, got.stdout+got.stderr)
					doc := requireContractObject(t, decodeGoldenDocument(t, got.stdout))
					assert.Equal(t, false, doc["success"])
					assert.Equal(t, "sudo: a password is required\n", doc["stderr"])
					assert.Equal(t, "disabled", doc["audit_status"])
					assert.NotContains(t, got.stdout, "sudo is not the first token")
				}
			})
		})
	}
}

func TestContractGoldenJSONAdmission(t *testing.T) {
	server := startSSHServer(t, serverOptions{})
	const blocked = "docker exec fixture psql -c 'SELECT 1'"
	for _, tc := range []struct {
		name, host, kind string
		prefix, suffix   []string
	}{
		{"compat-unknown-before-json", "--host=", "config", nil, []string{"--local=fixture", "--json", "probe"}},
		{"compat-incompatible-pty", "-h=", "config", nil, []string{"--pty", "--json", "probe"}},
		{"compat-separator-keeps-json-remote", "--host=", "", nil, []string{"--local=fixture", "--", "--json"}},
		{"compat-command-keeps-json-remote", "--host=", "", nil, []string{"--local=fixture", "probe", "--json"}},
		{"run-unknown-before-json", "--address=", "config", []string{"run"}, []string{"--unknown=fixture", "--json", "probe"}},
		{"run-block-reason", "--address=", "blocked", []string{"run"}, []string{"--json", "--", blocked}},
		{"run-block-quiet", "--address=", "blocked", []string{"run"}, []string{"--quiet", "--json", "--", blocked}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := append(append([]string{}, tc.prefix...), tc.host+server.host, "--port="+server.port, "--password-only")
			got := runSSHX(t, t.TempDir(), append(args, tc.suffix...), nil)
			require.Equal(t, 255, got.exitCode, got.stdout+got.stderr)
			assert.Zero(t, server.connections.Load(), "admission failure must not dial the fixture")
			if tc.kind == "" {
				assert.Empty(t, got.stdout, "a payload token must not enable JSON")
				assert.Contains(t, got.stderr, "unknown option")
				return
			}
			doc := requireContractObject(t, decodeGoldenDocument(t, got.stdout))
			assert.Equal(t, tc.kind, doc["error_kind"])
			assert.Equal(t, false, doc["executed"])
			assert.Equal(t, json.Number("-1"), doc["exit_code"])
			if tc.kind == "blocked" {
				assert.Equal(t, "admission", doc["phase"])
				assert.Equal(t, "not_started", doc["completion"])
				reason := requireContractObject(t, doc["error"])
				assert.Equal(t, "blocked", reason["kind"])
				assert.Contains(t, reason["message"], "bypasses the guarded SQL pipeline")
				if tc.name == "run-block-quiet" {
					assert.Empty(t, got.stderr)
				} else {
					assert.Contains(t, got.stderr, "sshx: block reason:")
					assert.Contains(t, got.stderr, "sshx sql")
				}
			}
		})
	}
}

func TestContractGoldenJSONExplicitSudoSuppressesPreflightHint(t *testing.T) {
	server := startSSHServer(t, serverOptions{})
	got := runSSHX(t, t.TempDir(), []string{
		"run", "--address=" + server.host, "--port=" + server.port, "--password-only",
		"--sudo", "--dry-run", "--json", "--", "cd /tmp && sudo id",
	}, nil)
	require.Zero(t, got.exitCode, got.stdout+got.stderr)
	assert.Empty(t, got.stderr, "the requested privileged wrapper is not a skipped auto-fill")
	doc := requireContractObject(t, decodeGoldenDocument(t, got.stdout))
	assert.Equal(t, true, doc["valid"])
	action := requireContractObject(t, doc["action"])
	assert.NotContains(t, action, "sudo_autofill_skipped")
	assert.Zero(t, server.connections.Load())
}

func requireContractObject(t *testing.T, value any) map[string]any {
	t.Helper()
	object, ok := value.(map[string]any)
	require.True(t, ok, "want JSON object, got %T", value)
	return object
}
