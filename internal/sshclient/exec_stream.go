package sshclient

import (
	"fmt"
	"io"
	"strings"
	"sync/atomic"
)

// RunCommandStream sends a binary stream over SSH stdin without allocating a
// copy or requesting a PTY. It owns stdin and closes it on every return.
// Closing stdin must unblock any ongoing Read. Specify command without a sudo
// prefix when useSudo is true.
func (c *SSHClient) RunCommandStream(command string, stdin io.ReadCloser, useSudo bool) (ExecResult, error) {
	if stdin == nil {
		return ExecResult{ExitCode: -1}, boundaryError("config", "prepare command", fmt.Errorf("command input stream is nil"))
	}
	stream := &commandStream{source: stdin}
	defer stream.stop()
	if strings.TrimSpace(command) == "" {
		return ExecResult{ExitCode: -1}, boundaryError("config", "prepare command", fmt.Errorf("command is empty"))
	}
	if useSudo {
		return c.executeSudoInput("sudo "+command, nil, true, stream)
	}
	return c.executeSession(command, nil, true, false, nil, stream)
}

// commandStream owns the sender so an SSH exit can cancel a blocked local
// reader. The session joins its sender before reading the copy outcome.
type commandStream struct {
	source   io.ReadCloser
	stopping atomic.Bool
	readErr  error
	copyErr  error
	complete bool
}

func (s *commandStream) Read(p []byte) (int, error) {
	n, err := s.source.Read(p)
	if err != nil && err != io.EOF && !s.stopping.Load() {
		s.readErr = err
	}
	return n, err
}

func (s *commandStream) send(w io.Writer) {
	_, s.copyErr = io.Copy(w, s)
	s.complete = s.copyErr == nil
}

func (s *commandStream) stop() {
	if !s.stopping.Swap(true) {
		_ = s.source.Close() //nolint:errcheck // a forced close only unblocks the producer
	}
}

func (s *commandStream) result(remote ExecResult) error {
	if s.readErr != nil {
		return boundaryError("local_io", "read command input", s.readErr)
	}
	if remote.ExitObserved && remote.ExitCode == 0 && !s.complete {
		if s.copyErr != nil {
			return boundaryError("remote_io", "send command input", s.copyErr)
		}
		return boundaryError("remote_io", "send command input", io.ErrUnexpectedEOF)
	}
	return nil
}
