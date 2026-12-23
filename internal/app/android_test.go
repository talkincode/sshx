package app

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestAndroidOptions(t *testing.T) {
	for _, tc := range []string{
		"info", "list phone", "doctor --adb-port=65536", "info phone --serial=other", "remove phone --serial=X", "remove phone --adb-port=5555", "add phone", "add invalid/name --serial=X", "info phone --on=host", "logcat phone --package=a;b", "launch phone bad/name", "shell phone", "shell phone --", "shell phone -- rm -rf /", "info phone -- echo hello", "push phone file relative", "pull phone relative file", "install phone file.txt", "info phone --replace", "screenshot phone", "logcat phone --duration=1s --lines=2", "logcat phone --timeout=30s --duration=30s", "logcat phone --lines=0", "shell phone --max-bytes=0 -- id", "shell phone --timeout=0s -- true", "shell phone --force -- id", "info phone --adb-port=1 --adb-port=2",
	} {
		t.Run(tc, func(t *testing.T) { _, err := parseAndroid(strings.Fields(tc)); require.Error(t, err) })
	}
	cmd, err := parseAndroid([]string{"shell", "phone", "--", "printf", "%s", "a'b", "--no-audit"})
	require.NoError(t, err)
	require.Equal(t, "'printf' '%s' 'a'\\''b' '--no-audit'", cmd.Command)
	cmd, err = parseAndroid([]string{"logcat", "--serial=X", "--duration=60s"})
	require.NoError(t, err)
	require.Greater(t, cmd.Timeout, time.Minute)
	cmd, err = parseAndroid([]string{"install", "phone", "--replace", "debug build.apk"})
	require.NoError(t, err)
	require.True(t, cmd.Replace)
	require.Equal(t, []string{"debug build.apk"}, cmd.Args)
}
func TestAndroidPayloadBoundary(t *testing.T) {
	t.Setenv("SSHX_NO_AUDIT", "false")
	c := ParseArgs([]string{"sshx", "android", "shell", "phone", "--", "echo", "--json", "--help", "--dry-run", "--no-audit"})
	require.Equal(t, "android", c.Mode)
	require.Equal(t, "shell", c.AndroidAction)
	require.False(t, c.DryRun)
	require.False(t, c.JSONOutput)
	require.Empty(t, c.HelpVerb)
	require.True(t, c.AuditEnabled)
	require.True(t, auditWouldMutateRemote(c))
	require.False(t, auditWouldWriteLocalState(c))
}
