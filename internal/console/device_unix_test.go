//go:build darwin || linux

package console

import (
	"context"
	"io"
	"testing"
	"time"

	"github.com/creack/pty"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestSerialPTY(t *testing.T) {
	m, s, err := pty.Open()
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, m.Close()); require.NoError(t, s.Close()) })
	p := Profile{Port: Port{Path: s.Name()}, Baud: 115200, Framing: "8N1"}
	saved, err := unix.IoctlGetTermios(int(s.Fd()), getAttr) // #nosec G115 -- tty descriptor
	require.NoError(t, err)
	d, err := openDevice(p)
	require.NoError(t, err)
	_, err = openDevice(p)
	require.ErrorIs(t, err, ErrBusy)
	done := make(chan error, 1)
	go func() {
		var b [3]byte
		_, readErr := io.ReadFull(m, b[:])
		if readErr == nil && string(b[:]) == "AT\r" {
			_, readErr = m.Write([]byte("OK\r\n"))
		}
		done <- readErr
	}()
	var r Result
	op := Operation{Action: "request", Send: []byte("AT\r"), Match: []byte("OK\r\n"), Timeout: time.Second, Limit: 32}
	err = exchange(t.Context(), d, op, &r)
	require.NoError(t, d.Close())
	require.NoError(t, err)
	require.NoError(t, <-done)
	require.Equal(t, "OK\r\n", string(r.Data))
	now, err := unix.IoctlGetTermios(int(s.Fd()), getAttr) // #nosec G115 -- tty descriptor
	require.NoError(t, err)
	require.Equal(t, saved, now)
	for _, action := range []string{"expect", "capture"} {
		r = Result{}
		err = Run(t.Context(), p, Operation{Action: action, Match: []byte("abc"), Timeout: 40 * time.Millisecond, Limit: 10}, &r)
		if action == "expect" {
			require.ErrorIs(t, err, context.DeadlineExceeded)
		} else {
			require.NoError(t, err)
		}
		require.Zero(t, r.Sent)
		require.Zero(t, r.Received)
	}
}
