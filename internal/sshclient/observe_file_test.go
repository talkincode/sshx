package sshclient

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

func TestObserveRegularFileOverSFTP(t *testing.T) {
	root := reliabilityDirectory(t)
	conn := reliabilitySFTP(t, root, true).client(t, t.Context())
	contents := bytes.Repeat([]byte{'a', 0, 0xff, '\n'}, sftpReadApertureBytes/4+1)
	const name = "remote [version].bin"
	require.NoError(t, os.WriteFile(filepath.Join(root, name), contents, 0o600))
	for _, remotePath := range []string{name, remoteFixturePath(root, name)} {
		actual, err := conn.ObserveRegularFile(remotePath)
		require.NoError(t, err)
		require.Equal(t, SHA256Hex(contents), actual)
	}
	for path, kind := range map[string]string{"missing": "not_found", ".": "not_regular", "": "config"} {
		actual, err := conn.ObserveRegularFile(path)
		require.Equal(t, kind, errorKind(t, err))
		require.Empty(t, actual)
	}
	if runtime.GOOS != "windows" {
		require.NoError(t, os.Symlink(name, filepath.Join(root, "link")))
		actual, err := conn.ObserveRegularFile("link")
		require.Equal(t, "not_regular", errorKind(t, err))
		require.Empty(t, actual)
	}
}

func TestObserveFileRefusesPartialDigest(t *testing.T) {
	for _, tc := range []struct{ fault, want string }{{"readback", "permission_denied"}, {"mismatch", "file_changed"}} {
		t.Run(tc.fault, func(t *testing.T) {
			client, _ := newApplyTestSFTP(t, tc.fault)
			const name = "/app.conf"
			require.NoError(t, writePrivateFile(client, name, []byte("before\n")))
			before, err := client.Lstat(name)
			require.NoError(t, err)
			// The fixture rejects or changes what the second open can read.
			first, err := client.Open(name)
			require.NoError(t, err)
			require.NoError(t, first.Close())
			digest, err := hashObservedFile(t.Context(), client, name, before)
			require.Equal(t, tc.want, errorKind(t, err))
			require.Empty(t, digest)
		})
	}
}

type observeCloseReader struct {
	io.ReaderAt
	close func() error
}

func (r observeCloseReader) Close() error { return r.close() }

type observeCloseFileGet struct{ sftp.Handlers }

func (f observeCloseFileGet) Fileread(req *sftp.Request) (io.ReaderAt, error) {
	reader, err := f.FileGet.Fileread(req)
	if err != nil {
		return nil, err
	}
	return observeCloseReader{reader, func() error {
		if req.Filepath == "/denied" {
			return sftp.ErrSSHFxPermissionDenied
		}
		return f.FileCmd.Filecmd(sftp.NewRequest("Remove", req.Filepath))
	}}, nil
}

func TestObserveFileConfirmsCloseAndFinalPath(t *testing.T) {
	base := sftp.InMemHandler()
	handlers := base
	handlers.FileGet = observeCloseFileGet{base}
	server := newReliabilityServer(t, nil, func(newChannel ssh.NewChannel, _ *ssh.ServerConn) {
		channel, requests, err := newChannel.Accept()
		if err != nil {
			return
		}
		defer func() { _ = channel.Close() }() //nolint:errcheck // fixture teardown
		for req := range requests {
			replyOK(req)
			if req.Type == "subsystem" {
				srv := sftp.NewRequestServer(channel, handlers)
				_ = srv.Serve() //nolint:errcheck // client closes its session
				return
			}
		}
	})
	conn := server.client(t, t.Context())
	for name, kind := range map[string]string{"/denied": "permission_denied", "/removed": "file_changed"} {
		writer, err := base.FilePut.Filewrite(&sftp.Request{Method: "Put", Filepath: name, Flags: 26})
		require.NoError(t, err)
		_, err = writer.WriteAt([]byte("fixture"), 0)
		require.NoError(t, err)
		digest, err := conn.ObserveRegularFile(name)
		require.Equal(t, kind, errorKind(t, err))
		require.Empty(t, digest)
	}
}

func TestObserveFileDeadlineInterruptsSFTP(t *testing.T) {
	for _, mode := range []string{"timeout", ErrorKindCancelled} {
		t.Run(mode, func(t *testing.T) {
			entered := make(chan struct{})
			server := newReliabilityServer(t, nil, func(newChannel ssh.NewChannel, _ *ssh.ServerConn) {
				channel, requests, err := newChannel.Accept()
				if err != nil {
					return
				}
				defer func() { _ = channel.Close() }() //nolint:errcheck // fixture teardown
				for req := range requests {
					replyOK(req)
					if req.Type == "subsystem" {
						close(entered)
						_, _ = io.Copy(io.Discard, channel) //nolint:errcheck // withhold the SFTP response until the connection closes
						return
					}
				}
			})
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			conn := server.client(t, ctx)
			if mode == "timeout" {
				conn.config.Timeout = 250 * time.Millisecond
			}
			done := make(chan error, 1)
			go func() {
				_, err := conn.ObserveRegularFile("/test")
				done <- err
			}()
			awaitReliability(t, entered)
			if mode == ErrorKindCancelled {
				cancel()
			}
			select {
			case err := <-done:
				require.Equal(t, mode, errorKind(t, err))
			case <-time.After(3 * time.Second):
				t.Fatal("stalled SFTP exchange did not stop")
			}
		})
	}
}
