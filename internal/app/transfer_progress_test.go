package app

import (
	"bytes"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestTransferProgressReportsThrottledByteStages(t *testing.T) {
	var output bytes.Buffer
	now := time.Unix(100, 0)
	report := transferProgress(&output, func() time.Time { return now })
	const size = 4 << 20

	report("relay", 0, size)
	now = now.Add(2 * time.Second)
	report("relay", size/4, size)
	require.Empty(t, output.String(), "short copies are silent")
	now = now.Add(2 * time.Second)
	report("relay", size/2, size)
	now = now.Add(500 * time.Millisecond)
	report("relay", 3*size/4, size)

	report("publish", size, size)
	report("verify", 0, size)
	now = now.Add(2 * time.Second)
	report("verify", size/2, size)
	require.Equal(t, "sshx: SFTP relay 2097152/4194304 bytes (50.0%, 0.5 MiB/s)\n"+
		"sshx: SFTP publish (4194304 bytes)\n"+
		"sshx: SFTP verify (4194304 bytes)\n"+
		"sshx: SFTP verify 2097152/4194304 bytes (50.0%, 1.0 MiB/s)\n", output.String())
}
