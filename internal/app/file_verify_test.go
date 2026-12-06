package app

import (
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/talkincode/sshx/internal/execution"
)

func TestFileVerifyPreviewBindsReadOnlyComparison(t *testing.T) {
	args := []string{
		"sshx", "file", "verify", "-h=192.0.2.10", "--path=conf/service.toml", "--dry-run", "--json",
	}
	snapshot, err := prepareOperation(ParseArgs(args))
	require.NoError(t, err)
	require.Equal(t, "file-verify", snapshot.plan.Action)
	require.Equal(t, execution.RiskRead, snapshot.plan.Risk)
	require.Equal(t, execution.Effects{}, snapshot.plan.Effects)
	require.True(t, snapshot.preview.WouldConnect)
	require.False(t, snapshot.preview.WouldExecute)
	require.False(t, snapshot.preview.WouldMutateRemote)
	require.False(t, snapshot.preview.WouldWriteLocalState)

	before, after := strings.Repeat("a", 64), strings.Repeat("b", 64)
	oldOption := "--before-sha256=" + strings.ToUpper(before)
	_, err = prepareOperation(ParseArgs(append(slices.Clone(args), oldOption)))
	require.ErrorContains(t, err, "together")
	_, err = prepareOperation(ParseArgs(append(slices.Clone(args), "--after-sha256=")))
	require.ErrorContains(t, err, "requires a 64-character SHA-256")

	comparison, err := prepareOperation(ParseArgs(append(slices.Clone(args), oldOption, "--after-sha256="+after)))
	require.NoError(t, err)
	require.Equal(t, "conf/service.toml", comparison.plan.Inputs["remote_path"])
	require.Equal(t, before, comparison.plan.Inputs["before_sha256"])
	require.Equal(t, after, comparison.plan.Inputs["expected_sha256"])
	require.NotEqual(t, snapshot.plan.PlanHash, comparison.plan.PlanHash)
}
