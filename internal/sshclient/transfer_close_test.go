package sshclient

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

func TestTransferClosesSFTPChannelWithoutWaitingForSubsystemExit(t *testing.T) {
	root := reliabilityDirectory(t)
	const payload = "verified before teardown"
	source, destination, local := filepath.Join(root, "source"), filepath.Join(root, "destination"), filepath.Join(root, "local")
	require.NoError(t, os.WriteFile(source, []byte(payload), 0o600))
	finished := make(chan struct{}, 2)
	peer := newReliabilityServer(t, nil, func(newChannel ssh.NewChannel, _ *ssh.ServerConn) {
		channel, requests, err := newChannel.Accept()
		if err != nil {
			return
		}
		defer func() { _ = channel.Close() }() //nolint:errcheck // fixture cleanup
		request, ok := <-requests
		if !ok || request.Type != "subsystem" {
			return
		}
		replyOK(request)
		// Fill more than the SSH receive window; opening SFTP must still drain
		// remote diagnostic output separately from the protocol stream.
		if _, writeErr := channel.Stderr().Write(bytes.Repeat([]byte{'x'}, (2<<20)+1)); writeErr != nil {
			return
		}
		backend, err := sftp.NewServer(channel, sftp.WithServerWorkingDirectory(root))
		if err != nil {
			return
		}
		_ = backend.Serve() //nolint:errcheck // EOF or explicit channel close ends reads
		finished <- struct{}{}
		// This subsystem does not exit or close its output on stdin EOF. SSH
		// still automatically acknowledges an explicit CHANNEL_CLOSE.
		ssh.DiscardRequests(requests)
		_ = backend.Close() //nolint:errcheck // fixture shutdown after channel close
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	src := reliabilitySFTP(t, root, false).client(t, ctx)
	dst := peer.client(t, ctx)

	checkOperation := func(operation func() (*SFTPOutcome, error)) {
		t.Helper()
		type result struct {
			out *SFTPOutcome
			err error
		}
		done := make(chan result, 1)
		go func() {
			out, err := operation()
			done <- result{out, err}
		}()
		awaitReliability(t, finished)
		select {
		case got := <-done:
			require.NoError(t, got.err)
			require.True(t, got.out.Verified)
			require.Equal(t, "completed", got.out.Completion)
			require.EqualValues(t, len(payload), got.out.BytesTransferred)
		case <-time.After(time.Second):
			t.Fatal("SFTP stalled after the peer stopped reading; closing its channel must not require subsystem exit")
		}
	}
	checkOperation(func() (*SFTPOutcome, error) {
		return src.TransferToResult(dst, remoteFixturePath(source), remoteFixturePath(destination))
	})
	checkOperation(func() (*SFTPOutcome, error) {
		return dst.CopyFile("download", local, remoteFixturePath(destination))
	})
	actual, err := os.ReadFile(local) // #nosec G304 -- isolated fixture path
	require.NoError(t, err)
	require.Equal(t, payload, string(actual))
}
