package e2e

import (
	"encoding/json"
	"io"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

func TestROSE2E_VerifyReadAndAuditBoundaries(t *testing.T) {
	const (
		before = "baseline metadata text"
		after  = "desired metadata text"
	)
	commands := make(chan string, 1)
	signer := newHostSigner(t)
	server := startSSHServer(t, serverOptions{hostSigner: signer, execHandler: func(ch ssh.Channel, command, _ string) {
		commands <- command
		_, _ = io.WriteString(ch, `{"schema":"sshx.ros.verify.v1","object":"system-script","name":"audit-test","count":1,"id":"*2","properties":{"comment":"`+after+`"}}`+"\r\n") //nolint:errcheck // fixture may disconnect
		sendExitStatus(ch, 0)
	}})
	home := t.TempDir()
	knownHosts := writeKnownHost(t, home, server, signer.PublicKey())
	args := []string{"ros", "-h=" + server.host, "-p=" + server.port, "-u=operator", "--no-key",
		"--known-hosts=" + knownHosts, "verify", "--object=system-script", "--name=audit-test", "--json",
		`--before={"comment":"` + before + `"}`, `--after={"comment":"` + after + `"}`}
	env := map[string]string{"SSH_PASSWORD": operatorPassword, "SSHX_NO_AUDIT": "false"}
	result := runSSHX(t, home, args, env)
	require.Zero(t, result.exitCode, result.stdout+result.stderr)
	command := <-commands
	require.Contains(t, command, "/system script find")
	require.Contains(t, command, "/system script get")
	for _, forbidden := range []string{"/system script set", "/system script run", "source", before, after} {
		require.NotContains(t, command, forbidden)
	}

	var response struct {
		State, ID, ExecutionID string
	}
	var document map[string]json.RawMessage
	require.NoError(t, json.Unmarshal([]byte(result.stdout), &document))
	require.NoError(t, json.Unmarshal(document["object_state"], &response.State))
	require.NoError(t, json.Unmarshal(document["object_id"], &response.ID))
	require.NoError(t, json.Unmarshal(document["execution_id"], &response.ExecutionID))
	require.Equal(t, "new", response.State)
	require.Equal(t, "*2", response.ID)
	require.JSONEq(t, `{"comment":"`+after+`"}`, string(document["observed_properties"]))
	require.JSONEq(t, `"unchanged"`, string(document["change_state"]))
	require.JSONEq(t, `"read"`, string(document["risk"]))

	audit := runSSHX(t, home, []string{"audit", "query", "--json"}, nil)
	require.Zero(t, audit.exitCode, audit.stderr)
	require.Contains(t, audit.stdout, response.ExecutionID)
	require.Contains(t, audit.stdout, "ros_property_sha256")
	require.NotContains(t, audit.stdout, before)
	require.NotContains(t, audit.stdout, after)

	connections := server.connections.Load()
	for _, invalid := range []string{"--allow-write", "--name=duplicate"} {
		rejected := runSSHX(t, home, append(args, invalid), env)
		require.Equal(t, 255, rejected.exitCode, rejected.stdout)
		require.Contains(t, rejected.stdout, `"error_kind":"config"`)
		require.Equal(t, connections, server.connections.Load(), "invalid verification must stay offline")
	}
}

func TestROSE2E_VerifyPermissionFailureWithZeroExit(t *testing.T) {
	server := startSSHServer(t, serverOptions{execHandler: func(ch ssh.Channel, _, _ string) {
		_, _ = io.WriteString(ch, "failure: not enough permissions (fixture-only detail)\r\n") //nolint:errcheck // fixture may disconnect
		sendExitStatus(ch, 0)
	}})
	result := runSSHX(t, t.TempDir(), []string{"ros", "-h=" + server.host, "-p=" + server.port,
		"-u=operator", "--no-key", "--accept-unknown-host", "verify", "--object=system-script",
		"--name=unreadable", "--properties=comment", "--json"}, map[string]string{"SSH_PASSWORD": operatorPassword})
	require.Equal(t, 255, result.exitCode, result.stdout)
	require.Contains(t, result.stdout, `"error_kind":"permission_denied"`)
	require.Contains(t, result.stdout, `"object_state":"unreadable"`)
	require.NotContains(t, result.stdout, "observed_properties")
	require.NotContains(t, result.stdout, "fixture-only detail")
}
