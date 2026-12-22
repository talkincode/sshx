package sshclient

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/talkincode/sshx/internal/console"
)

// SerialConsole uses a dedicated, non-PTY exec channel, never a shell login
// or a forward. Closing this single-use transport interrupts stalled I/O.
func (c *SSHClient) SerialConsole(p *console.Profile, op console.Operation, r *console.Result) (ports []console.Port, err error) {
	conn, err := c.sshConnection()
	if err != nil {
		return nil, err
	}
	var expired atomic.Bool
	watchdog := time.AfterFunc(20*time.Second, func() {
		expired.Store(true)
		_ = c.ForceClose() //nolint:errcheck // interrupt blocked SSH operations
	})
	defer func() {
		watchdog.Stop()
		if expired.Load() {
			err = context.DeadlineExceeded
		}
	}()
	session, err := conn.NewSession()
	if err != nil {
		return nil, c.transportError("protocol", "serial session", err)
	}
	defer func() { _ = session.Close() }() //nolint:errcheck // Wait normally closes the channel
	in, err := session.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := session.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err = session.Start(console.RemoteCommand()); err != nil {
		return nil, console.ErrBridge
	}
	ports, err = console.RunRemote(c.transportContext(), in, out, watchdog, p, op, r)
	if waitErr := session.Wait(); err == nil && waitErr != nil {
		err = console.ErrDisconnected
	}
	if cause := c.transportContext().Err(); cause != nil {
		return ports, cause
	}
	return ports, err
}
