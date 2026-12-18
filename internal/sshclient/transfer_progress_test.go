package sshclient

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

type transferProgressSample struct {
	phase       string
	done, total int64
}

func TestTransferProgressCountsEachFileAndReadback(t *testing.T) {
	root := reliabilityDirectory(t)
	source, destination := filepath.Join(root, "source"), filepath.Join(root, "missing-parent", "destination")
	require.NoError(t, os.Mkdir(source, 0o700))
	payload := bytes.Repeat([]byte{0xfa}, sftpReadApertureBytes+10)
	require.NoError(t, os.WriteFile(filepath.Join(source, "a"), payload, 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(source, "b"), []byte("second"), 0o600))
	src := reliabilitySFTP(t, root, false).client(t, context.Background())
	dst := reliabilitySFTP(t, root, false).client(t, context.Background())
	var samples []transferProgressSample
	src.config.TransferProgress = func(phase string, done, total int64) {
		samples = append(samples, transferProgressSample{phase, done, total})
	}

	out, err := src.TransferToResult(dst, remoteFixturePath(source), remoteFixturePath(destination))
	require.NoError(t, err)
	require.True(t, out.Verified)
	require.EqualValues(t, len(payload)+len("second"), out.BytesTransferred, "readback is not counted as transferred bytes")
	require.False(t, out.DirectoryAtomic)
	size := int64(len(payload))
	require.Equal(t, []transferProgressSample{
		{"relay", 0, size}, {"relay", sftpReadApertureBytes, size}, {"relay", size, size},
		{"publish", size, size},
		{"verify", 0, size}, {"verify", sftpReadApertureBytes, size}, {"verify", size, size},
		{"relay", 0, 6}, {"relay", 6, 6}, {"publish", 6, 6}, {"verify", 0, 6}, {"verify", 6, 6},
	}, samples, "the relay and observed readback count bytes separately, per file")
}

func TestTransferProgressCancellationPreservesDestination(t *testing.T) {
	root := reliabilityDirectory(t)
	source, destination := filepath.Join(root, "source"), filepath.Join(root, "destination")
	payload := bytes.Repeat([]byte{0xfa}, 2*sftpReadApertureBytes)
	require.NoError(t, os.WriteFile(source, payload, 0o600))
	require.NoError(t, os.WriteFile(destination, []byte("original"), 0o600))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	src := reliabilitySFTP(t, root, false).client(t, ctx)
	dst := reliabilitySFTP(t, root, false).client(t, context.Background())
	var samples []transferProgressSample
	src.config.TransferProgress = func(phase string, done, total int64) {
		samples = append(samples, transferProgressSample{phase, done, total})
		if phase == "relay" && done > 0 {
			cancel()
		}
	}

	out, err := src.TransferToResult(dst, remoteFixturePath(source), remoteFixturePath(destination))
	require.Equal(t, ErrorKindCancelled, errorKind(t, err))
	require.True(t, out.Partial)
	require.False(t, out.Verified)
	require.Equal(t, "unchanged", out.ChangeState)
	require.EqualValues(t, sftpReadApertureBytes, out.BytesTransferred)
	require.Equal(t, []transferProgressSample{{"relay", 0, int64(len(payload))}, {"relay", sftpReadApertureBytes, int64(len(payload))}}, samples)
	actual, err := os.ReadFile(destination) // #nosec G304 -- isolated fixture path
	require.NoError(t, err)
	require.Equal(t, "original", string(actual))
}
