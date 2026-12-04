package sshclient

import (
	"bytes"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestRunCommandStreamBinaryInput(t *testing.T) {
	host, port := startTestSSHServer(t)
	client := dialTestClient(t, host, port)
	client.config.Timeout = 3 * time.Second
	client.config.UsePTY = true
	client.config.SudoPassword = "sudo-fixture" // #nosec G101 -- isolated test credential.
	payload := []byte{0xff, 0x00, '\r', '\n', 0x80, 'x'}

	for _, mode := range []struct {
		useSudo bool
		prefix  string
	}{{false, "payload:"}, {true, "sudo-payload:"}} {
		result, err := client.RunCommandStream("sh -s --", io.NopCloser(bytes.NewReader(payload)), mode.useSudo)
		require.NoError(t, err)
		require.True(t, result.ExitObserved)
		require.Zero(t, result.ExitCode)
		require.Equal(t, append([]byte(mode.prefix), payload...), []byte(result.Stdout))
		require.Empty(t, result.Stderr)
	}
}

func TestRunCommandStreamReturnsInputError(t *testing.T) {
	host, port := startTestSSHServer(t)
	client := dialTestClient(t, host, port)
	client.config.Timeout = 3 * time.Second
	client.config.SudoPassword = "sudo-fixture" // #nosec G101 -- isolated test credential.
	inputErr := errors.New("local export failed")

	for _, useSudo := range []bool{false, true} {
		reader, writer := io.Pipe()
		require.NoError(t, writer.CloseWithError(inputErr))

		result, err := client.RunCommandStream("sh -s --", reader, useSudo)
		require.ErrorIs(t, err, inputErr)
		var boundary *BoundaryError
		require.ErrorAs(t, err, &boundary)
		require.Equal(t, "local_io", boundary.Kind)
		require.True(t, result.ExitObserved)
		require.Zero(t, result.ExitCode)
	}
}

func TestRunCommandStreamUnblocksReaderOnEarlyExit(t *testing.T) {
	host, port := startTestSSHServer(t)
	client := dialTestClient(t, host, port)
	client.config.Timeout = 3 * time.Second
	client.config.SudoPassword = "sudo-fixture" // #nosec G101 -- isolated test credential.

	for _, useSudo := range []bool{false, true} {
		reader, writer := io.Pipe()
		written := make(chan error, 1)
		go func() {
			_, err := writer.Write([]byte{0xff})
			written <- err
		}()

		result, err := client.RunCommandStream("exit-after-byte", reader, useSudo)
		require.NoError(t, <-written)
		_, writeErr := writer.Write([]byte{0xff})
		require.ErrorIs(t, writeErr, io.ErrClosedPipe)
		require.NoError(t, writer.Close())
		var boundary *BoundaryError
		require.ErrorAs(t, err, &boundary)
		require.Equal(t, "remote_io", boundary.Kind)
		require.True(t, result.ExitObserved)
		require.Zero(t, result.ExitCode)
	}
}

func TestRunCommandStreamUnblocksReaderOnTimeout(t *testing.T) {
	host, port := startTestSSHServer(t)
	client := dialTestClient(t, host, port)
	client.config.Timeout = 200 * time.Millisecond
	reader, writer := io.Pipe()
	t.Cleanup(func() { _ = writer.Close() }) //nolint:errcheck // best-effort fixture cleanup

	result, err := client.RunCommandStream("sh -s --", reader, false)
	require.ErrorIs(t, err, ErrCommandTimeout)
	require.True(t, result.Started)
	require.False(t, result.ExitObserved)
	_, err = writer.Write([]byte{0xff})
	require.ErrorIs(t, err, io.ErrClosedPipe)
}
