package app

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/talkincode/sshx/internal/android"
	"github.com/talkincode/sshx/internal/console"
	"github.com/talkincode/sshx/internal/execution"
	"github.com/talkincode/sshx/internal/sshclient"
)

func TestConsolePlanBindsAdapterAndJumpIdentity(t *testing.T) {
	c := planTestConfig(t)
	c.Mode, c.ConsoleAction, c.Command = "console", "expect", ""
	jump := *c
	jump.HostAlias, jump.Host = "edge", "192.0.2.2"
	c.JumpChain = []*sshclient.Config{&jump}
	p := console.Profile{Name: "board", On: "lab", Port: console.Port{Serial: "PRIVATE_SERIAL", Path: "port"}, Baud: 115200, Framing: "8N1"}
	cmd, err := parseConsole([]string{"expect", "board", "--match=PRIVATE_MATCH"}, true)
	require.NoError(t, err)
	preview := func() *execution.Plan {
		r := consoleReply{deviceReply: newDeviceReply(c, "sshx.console.v1", "expect"), Transport: "ssh"}
		require.NoError(t, r.admitConsole(c, p, cmd.Operation))
		require.True(t, r.Plan.Bindable)
		return r.Plan
	}
	plan := preview()
	public, err := json.Marshal(plan)
	require.NoError(t, err)
	require.NotContains(t, string(public), "PRIVATE_")
	p.Port.Serial = "OTHER"
	require.NotEqual(t, plan.PlanHash, preview().PlanHash)
	p.Port.Serial = "PRIVATE_SERIAL"
	jump.Host = "192.0.2.3"
	require.NotEqual(t, plan.PlanHash, preview().PlanHash)
	jump.Host = "192.0.2.2"
	c.ExpectPlan = plan.PlanHash
	require.Equal(t, plan.PlanHash, preview().PlanHash)
	require.NotEmpty(t, jump.ExpectedKeyFingerprint)
	require.NotEmpty(t, jump.KnownHostsData)
}

func TestAndroidPlanBindsProfileAndUI(t *testing.T) {
	p := android.Profile{Name: "phone", Serial: "PRIVATE_SERIAL", Port: 5037, Model: "Phone", Product: "board"}
	preview := func(args ...string) string {
		cmd, err := parseAndroid(args)
		require.NoError(t, err)
		c := &sshclient.Config{Mode: "android", AndroidAction: cmd.Action, DryRun: true}
		r := androidReply{deviceReply: newDeviceReply(c, "sshx.android.v1", cmd.Action)}
		cleanup, err := r.admitAndroid(t.Context(), c, p, &cmd)
		require.NoError(t, err)
		require.Nil(t, cleanup)
		public, err := json.Marshal(r.Plan)
		require.NoError(t, err)
		require.NotContains(t, string(public), "PRIVATE_")
		return r.PlanHash
	}
	h := preview("wait", "phone", "--text=PRIVATE_TEXT")
	require.Equal(t, h, preview("wait", "phone", "--state=present", "--interval=250ms", "--text=PRIVATE_TEXT", "--timeout=10000ms"))
	require.NotEqual(t, h, preview("wait", "phone", "--text=PRIVATE_TEXT", "--interval=300ms"))
	require.NotEqual(t, h, preview("wait", "phone", "--text=PRIVATE_TEXT", "--state=gone"))
	p.Model = "Other"
	require.NotEqual(t, h, preview("wait", "phone", "--text=PRIVATE_TEXT"))
	require.NotEqual(t, preview("tap", "phone", "1", "2"), preview("tap", "phone", "2", "1"))
	require.NotEqual(t, preview("swipe", "phone", "--direction=up"), preview("swipe", "phone", "--direction=down"))
}

func TestAndroidBoundPushUsesReviewedSnapshot(t *testing.T) {
	src := filepath.Join(t.TempDir(), "source.bin")
	data := []byte("original")
	require.NoError(t, os.WriteFile(src, data, 0600))
	cmd, err := parseAndroid([]string{"push", "phone", src, "/data/local/tmp/destination"})
	require.NoError(t, err)
	p := &execution.Plan{Inputs: map[string]string{}}
	cleanup, err := prepareAndroidFile(t.Context(), &cmd, p, true)
	require.NoError(t, err)
	require.NotNil(t, cleanup)
	t.Cleanup(func() { require.NoError(t, cleanup()) })
	require.Equal(t, execution.Digest(data), p.Inputs["payload_sha256"])
	require.NoError(t, os.WriteFile(src, []byte("modified"), 0600))
	snapshot, err := os.ReadFile(cmd.Args[0]) // #nosec G304 -- test snapshot.
	require.NoError(t, err)
	require.Equal(t, data, snapshot)
	require.Equal(t, filepath.Base(src), filepath.Base(cmd.Args[0]))
}
