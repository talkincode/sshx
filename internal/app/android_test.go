package app

import (
	"context"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/talkincode/sshx/internal/android"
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

func TestAndroidUIOptions(t *testing.T) {
	for _, tc := range []string{
		"ui", "ui phone --id=thing", "ui phone --package=a;b", "tap phone", "tap phone -1 3", "tap phone 3 4 --text=Label", "tap phone 65536 10", "tap phone 0", "tap phone --clear",
		"input phone", "input phone --stdin --clear", "input phone --text=hi --stdin", "input phone --clear --text=hi", "input phone --stdin --stdin", "input phone --text=", "input phone --text=" + strings.Repeat("x", 16385),
		"swipe phone 1 2 1 02", "swipe phone --direction=north", "swipe phone 1 2 3 4 --direction=up", "swipe phone --direction=up --duration=1ms", "swipe phone --direction=left --timeout=200ms",
		"wait phone", "wait phone --state=gone --package=com.example", "wait phone --text=abc --interval=1ms", "wait phone --text=abc --state=ready", "wait phone --stdin",
	} {
		_, err := parseAndroid(strings.Fields(tc))
		require.Error(t, err, tc[:min(60, len(tc))])
	}
	cmd, err := parseAndroid([]string{"input", "phone", "--id=message", "--text=你好 $USER 😀"})
	require.NoError(t, err)
	require.Equal(t, "你好 $USER 😀", cmd.UI.Value)
	require.Empty(t, cmd.UI.Text)
	cmd, err = parseAndroid([]string{"wait", "--serial=demo", "--text=Ready", "--id=status", "--state=enabled", "--package=com.example"})
	require.NoError(t, err)
	require.Equal(t, "Ready", cmd.UI.Text)
	require.Equal(t, "enabled", cmd.UI.State)
	require.Equal(t, int64(10000), cmd.UI.TimeoutMS)
	require.Equal(t, int64(250), cmd.UI.IntervalMS)
	cmd, err = parseAndroid(strings.Fields("swipe phone 10 100 10 30 --duration=1s"))
	require.NoError(t, err)
	require.Equal(t, []int{10, 100, 10, 30}, cmd.UI.Points)
	require.Equal(t, int64(1000), cmd.UI.DurationMS)
	for _, action := range []string{"ui", "tap", "input", "swipe", "wait"} {
		c := ParseArgs([]string{"sshx", "android", action, "phone", "--json"})
		require.Equal(t, action, c.AndroidAction)
		require.Equal(t, action != "ui" && action != "wait", auditWouldMutateRemote(c))
	}
}

func TestAndroidInputAndTree(t *testing.T) {
	value, err := readAndroidStdin(t.Context(), strings.NewReader("中文\n"))
	require.NoError(t, err)
	require.Equal(t, "中文\n", value)
	ctx, cancel := context.WithCancel(t.Context())
	in, w := io.Pipe()
	cancel()
	_, err = readAndroidStdin(ctx, in)
	require.ErrorIs(t, err, context.Canceled)
	require.NoError(t, w.Close())
	require.NoError(t, in.Close())
	var tree strings.Builder
	err = printAndroidTree(&tree, []android.UINode{
		{Class: "Root", Package: "com.example", Enabled: true, Visible: true},
		{Index: 1, Depth: 1, ResourceID: "message", Class: "Field", Text: "hi\x1b[2J\n", Editable: true, Focused: true, Visible: true, Enabled: true},
	})
	require.NoError(t, err)
	require.Contains(t, tree.String(), "\n  1 ")
	require.Contains(t, tree.String(), `text="hi\x1b[2J\n" editable focused`)
	require.NotContains(t, tree.String(), "\x1b")
}
