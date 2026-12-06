package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type rosLiveResult struct {
	Success           bool              `json:"success"`
	State             string            `json:"object_state"`
	ID                string            `json:"object_id"`
	Properties        map[string]string `json:"observed_properties"`
	ExecutionID       string            `json:"execution_id"`
	Completion        string            `json:"completion"`
	ChangeState       string            `json:"change_state"`
	ErrorKind         string            `json:"error_kind"`
	AuditStatus       string            `json:"audit_status"`
	Stdout            string            `json:"stdout"`
	ConnectionSuccess bool              `json:"connection_success"`
	ProbeStatus       string            `json:"probe_status"`
}

// Set SSHX_E2E_ROUTEROS_HOST to a configured test-device alias. This opt-in
// lane briefly creates one inert /system script, changes only its comment,
// and removes it. It never runs the stored script.
func TestROSVerifyLiveAfterLostAcknowledgement(t *testing.T) {
	alias := os.Getenv("SSHX_E2E_ROUTEROS_HOST")
	if testing.Short() || alias == "" {
		t.Skip("requires SSHX_E2E_ROUTEROS_HOST naming an explicitly selected RouterOS test device")
	}
	if runtime.GOOS == "windows" {
		t.Skip("interrupting a live SSH exec uses a POSIX process signal")
	}
	for _, key := range []string{"SSH_ACCEPT_UNKNOWN_HOST", "SSH_INSECURE_HOST_KEY", "SSH_FORCE", "SSH_NO_SAFETY_CHECK", "SSHX_NO_AUDIT"} {
		t.Setenv(key, "false")
	}
	t.Setenv("SSHX_AUDIT_OUTPUT", t.TempDir())

	check := func(wantExit int, args ...string) rosLiveResult {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, testBinary, args...) // #nosec G204 G702 -- test binary and fixed verbs; configured host passed as a single flag value.
		out, err := cmd.Output()
		exit := 0
		if err != nil {
			var status *exec.ExitError
			require.ErrorAs(t, err, &status)
			exit = status.ExitCode()
		}
		var result rosLiveResult
		require.NoError(t, json.Unmarshal(out, &result), "sshx exit %d", exit)
		require.Equal(t, wantExit, exit, "sshx error_kind=%s, object_state=%s", result.ErrorKind, result.State)
		return result
	}
	// --host-test requires a configured alias. Fail here before the ros verb's
	// compatibility fallback to using an unconfigured name as a DNS address.
	host := check(0, "--host-test="+alias, "--json")
	require.True(t, host.ConnectionSuccess)
	require.Equal(t, "passed", host.ProbeStatus)
	name := "sshx-vfy-" + randomHex(t, 8)
	oldComment, newComment := name+"-old", name+"-new"
	base := []string{"ros", "-h=" + alias, "--strict-host-key", "--json"}
	invoke := func(exit int, args ...string) rosLiveResult {
		t.Helper()
		return check(exit, append(append([]string{}, base...), args...)...)
	}
	verify := func(exit int, properties string, comparisons ...string) rosLiveResult {
		t.Helper()
		args := []string{"verify", "--object=system-script", "--name=" + name, "--properties=" + properties}
		return invoke(exit, append(args, comparisons...)...)
	}
	options := []string{fmt.Sprintf(`--before={"comment":"%s"}`, oldComment), fmt.Sprintf(`--after={"comment":"%s"}`, newComment)}
	missing := verify(255, "comment")
	require.Equal(t, "unreadable", missing.State)
	require.Equal(t, "not_found", missing.ErrorKind)
	count := func(selector string) string {
		t.Helper()
		result := invoke(0, "raw", "/system/script/print count-only "+selector)
		require.True(t, result.Success)
		return strings.TrimSpace(result.Stdout)
	}
	nameSelector := fmt.Sprintf(`where name="%s"`, name)
	require.Equal(t, "0", count(nameSelector))
	t.Logf("RouterOS fixture %s on %s", name, alias)

	// Cleanup also works after a lost add reply or a failed verifier. Both the
	// exact random name and owned comment must still match at removal time.
	t.Cleanup(func() {
		for _, marker := range []string{oldComment, newComment} {
			selector := fmt.Sprintf(`%s and comment="%s"`, nameSelector, marker)
			switch n := count(selector); n {
			case "0":
			case "1":
				require.True(t, invoke(0, "--allow-write", "raw", "/system script remove [find "+selector+"]").Success)
			default:
				t.Fatalf("ambiguous fixture %s (%s matches)", name, n)
			}
		}
		require.Equal(t, "0", count(nameSelector))
		t.Logf("Confirmed %s absent", name)
	})
	create := fmt.Sprintf(`/system script add name="%s" comment="%s" source=":local x 0" policy=read dont-require-permissions=no`, name, oldComment)
	require.True(t, invoke(0, "--allow-write", "raw", create).Success)
	initial := verify(0, "comment,policy,dont-require-permissions")
	require.Equal(t, "observed", initial.State)
	require.Equal(t, oldComment, initial.Properties["comment"])
	require.Equal(t, "read", initial.Properties["policy"])
	require.Equal(t, "no", initial.Properties["dont-require-permissions"])
	require.Len(t, initial.Properties, 3)
	require.Equal(t, "1", count(nameSelector+" and run-count=0"))
	require.NotEmpty(t, initial.ID)
	old := verify(255, "comment", options...)
	require.Equal(t, "old", old.State)
	require.Equal(t, "verification_failed", old.ErrorKind)

	// The only change occurs before the delay. After a second SSH connection
	// independently sees it, interrupt sshx before the waiting exec can exit.
	command := fmt.Sprintf(`/system script set [find %s and comment="%s"] comment="%s"; :delay 40s`, nameSelector, oldComment, newComment)
	ctx, cancel := context.WithTimeout(context.Background(), 55*time.Second)
	defer cancel()
	writer := exec.CommandContext(ctx, testBinary, append(base, "--allow-write", "raw", command)...) // #nosec G204 G702 -- alias is one argv value, remote command contains only fixture-generated identifiers.
	var output bytes.Buffer
	writer.Stdout = &output
	require.NoError(t, writer.Start())
	waited := false
	defer func() {
		if !waited {
			cancel()
			_ = writer.Wait() //nolint:errcheck // stop the unfinished test invocation before fixture cleanup
		}
	}()
	selector := fmt.Sprintf(`%s and comment="%s"`, nameSelector, newComment)
	deadline := time.Now().Add(20 * time.Second)
	for count(selector) != "1" {
		require.True(t, time.Now().Before(deadline), "comment update was not visible in time")
		time.Sleep(250 * time.Millisecond)
	}
	require.NoError(t, writer.Process.Signal(os.Interrupt))
	waitErr := writer.Wait()
	waited = true
	var interrupted *exec.ExitError
	require.True(t, errors.As(waitErr, &interrupted), "held exec unexpectedly finished normally")
	require.Equal(t, 255, interrupted.ExitCode())
	var original rosLiveResult
	require.NoError(t, json.Unmarshal(output.Bytes(), &original))
	require.False(t, original.Success)
	require.Equal(t, "cancelled", original.ErrorKind)
	require.Contains(t, []string{"unknown", "partial"}, original.Completion)
	require.Equal(t, "unknown", original.ChangeState)
	require.Equal(t, "written", original.AuditStatus)
	require.NotEmpty(t, original.ExecutionID)

	current := verify(0, "comment", options...)
	require.Equal(t, "new", current.State)
	require.Equal(t, map[string]string{"comment": newComment}, current.Properties)
	require.Equal(t, initial.ID, current.ID)
	require.Equal(t, "unchanged", current.ChangeState)
	require.Equal(t, "written", current.AuditStatus)
	require.NotEmpty(t, current.ExecutionID)
	require.NotEqual(t, original.ExecutionID, current.ExecutionID)
	diverged := verify(255, "comment", `--before={"comment":"other-old"}`, `--after={"comment":"other-new"}`)
	require.Equal(t, "diverged", diverged.State)
	require.Equal(t, "verification_failed", diverged.ErrorKind)
	require.Equal(t, "1", count(nameSelector+" and run-count=0"))
	t.Logf("mutation %s completion=%s change_state=%s; independent verification %s object_id=%s state=%s",
		original.ExecutionID, original.Completion, original.ChangeState, current.ExecutionID, current.ID, current.State)
}
