package sshclient

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/talkincode/sshx/pkg/logger"
	"golang.org/x/crypto/ssh"
)

// RunCommand preserves nonzero remote exits as results, not transport errors.
func (c *SSHClient) RunCommand(capture bool) (ExecResult, error) {
	return c.runConfiguredCommand(capture, c.config.UsePTY && !capture, nil)
}

// RunCommandInput runs the configured command with caller-supplied stdin data.
func (c *SSHClient) RunCommandInput(input []byte) (ExecResult, error) {
	if input == nil {
		return c.RunCommand(true)
	}
	return c.runConfiguredCommand(true, false, bytes.NewReader(input))
}

func (c *SSHClient) runConfiguredCommand(capture, pty bool, input io.Reader) (ExecResult, error) {
	if c.config.SafetyCheck && !c.config.Force {
		if err := ValidateCommand(c.config.Command); err != nil {
			return ExecResult{ExitCode: -1}, boundaryError("blocked", "validate command", err)
		}
	}
	command := c.config.Command
	if c.config.RunUseSudo && !CommandUsesSudo(command) {
		// Use one privileged shell for the complete original command, including
		// any pipelines, redirections and compound commands. Validation above
		// still examines the original command, not the generated wrapper.
		return c.executeSudo("sudo sh -c "+quoteShellArgument(command), input, capture)
	}
	if (c.config.RunUseSudo || c.config.SudoPassword != "" || c.config.SudoPasswordSource != nil) && CommandAllowsSudoAutofill(command) {
		return c.executeSudo(command, input, capture)
	}
	return c.execute(command, input, capture, pty)
}

// RunScript streams a collector without installing it on the remote host.
func (c *SSHClient) RunScript(payload []byte, useSudo bool) (ExecResult, error) {
	return c.RunScriptWithShell(payload, "sh", useSudo)
}

func (c *SSHClient) RunScriptWithShell(payload []byte, shell string, useSudo bool, args ...string) (ExecResult, error) {
	if shell == "" {
		shell = "sh"
	}
	if !shellNames[shell] {
		return ExecResult{ExitCode: -1}, boundaryError("config", "prepare script", fmt.Errorf("unsupported script shell %q", shell))
	}
	limit := c.config.MaxPayloadBytes
	if limit <= 0 {
		limit = MaxCaptureBytes
	}
	if len(payload) > limit {
		return ExecResult{ExitCode: -1}, boundaryError("config", "prepare script", fmt.Errorf("collector payload exceeds %d-byte limit", limit))
	}
	command := shell + " -s --"
	for _, arg := range args {
		if strings.ContainsRune(arg, 0) {
			return ExecResult{ExitCode: -1}, boundaryError("config", "prepare script", fmt.Errorf("script argument contains NUL"))
		}
		command += " " + quoteShellArgument(arg)
	}
	if useSudo {
		return c.executeSudo("sudo "+command, bytes.NewReader(payload), true)
	}
	return c.execute(command, bytes.NewReader(payload), true, false)
}

func quoteShellArgument(value string) string {
	return "'" + strings.ReplaceAll(value, "'", `'\''`) + "'"
}

// RunCommandWithInput carries caller-prepared data and secrets over stdin.
func (c *SSHClient) RunCommandWithInput(command string, stdin []byte) (ExecResult, error) {
	if strings.TrimSpace(command) == "" {
		return ExecResult{ExitCode: -1}, boundaryError("config", "prepare command", fmt.Errorf("command is empty"))
	}
	return c.execute(command, bytes.NewReader(stdin), true, false)
}

// RunSudoCommandWithInput isolates the sudo conversation from application stdin.
func (c *SSHClient) RunSudoCommandWithInput(command string, stdin []byte) (ExecResult, error) {
	return c.executeSudo(command, bytes.NewReader(stdin), true)
}

func (c *SSHClient) execute(command string, stdin io.Reader, capture, pty bool) (ExecResult, error) {
	return c.executeSession(command, stdin, capture, pty, nil, nil)
}

func (c *SSHClient) executeSession(command string, stdin io.Reader, capture, pty bool, auth *sudoExchange, stream *commandStream) (ExecResult, error) {
	result := ExecResult{ExitCode: -1}
	conn, err := c.sshConnection()
	if err != nil {
		return result, err
	}
	session, err := conn.NewSession()
	if err != nil {
		return result, c.transportError("connect", "create session", err)
	}
	defer func() { _ = session.Close() }() //nolint:errcheck // best-effort session teardown
	var streamInput io.WriteCloser
	var finishAuth func()
	if auth == nil && stream == nil {
		session.Stdin = stdin
	} else {
		input, pipeErr := session.StdinPipe()
		if pipeErr != nil {
			return result, pipeErr
		}
		if auth == nil {
			streamInput = input
		} else {
			auth.start(input, stream)
			stopped := false
			finishAuth = func() {
				if stopped {
					return
				}
				stopped = true
				close(auth.stop)
				if stream != nil {
					stream.stop()
				}
				_ = session.Close() //nolint:errcheck // unblock the sender; only it owns stdin CloseWrite
				<-auth.done
			}
			defer finishAuth()
		}
	}
	if pty {
		modes := ssh.TerminalModes{ssh.ECHO: 0, ssh.TTY_OP_ISPEED: 14400, ssh.TTY_OP_OSPEED: 14400}
		if ptyErr := session.RequestPty("xterm", 80, 40, modes); ptyErr != nil {
			if c.transportContext().Err() != nil {
				return result, c.transportError("connect", "request PTY", ptyErr)
			}
			logger.GetLogger().Warning("failed to request PTY: %v", ptyErr)
		}
	}
	stdout, stderr := newCappedBuffer(c.captureLimit()), newCappedBuffer(c.captureLimit())
	if capture {
		session.Stdout, session.Stderr = stdout, stderr
	} else {
		session.Stdout, session.Stderr = os.Stdout, os.Stderr
	}
	var control, outputControl *sudoControlWriter
	var redactStdout, redactStderr *sudoOutputRedactor
	if auth != nil {
		redactStdout = &sudoOutputRedactor{dst: session.Stdout, auth: auth}
		redactStderr = &sudoOutputRedactor{dst: session.Stderr, auth: auth}
		control = &sudoControlWriter{dst: redactStderr, auth: auth}
		session.Stderr = control
		// A shell redirection may put framing on stdout. Remove it from
		// the transcript without authorizing credential delivery there.
		outputControl = &sudoControlWriter{dst: redactStdout, auth: auth, passive: true}
		session.Stdout = outputControl
	}
	ctx := c.transportContext()
	var cancel context.CancelFunc
	if c.config.Timeout > 0 {
		ctx, cancel = context.WithTimeoutCause(ctx, c.config.Timeout, ErrCommandTimeout)
		defer cancel()
	}
	finished := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		_ = c.Close() //nolint:errcheck // socket teardown unblocks Start, Wait and SSH copies
		close(finished)
	})
	err = ctx.Err()
	if err == nil {
		result.StartAttempted = true
		err = session.Start(command)
		if err == nil {
			result.Started = true
			var streamDone chan struct{}
			if streamInput != nil {
				streamDone = make(chan struct{})
				go func() {
					defer close(streamDone)
					defer func() { _ = streamInput.Close() }() //nolint:errcheck // sender owns SSH EOF
					stream.send(streamInput)
				}()
			}
			err = session.Wait()
			if streamDone != nil {
				stream.stop()
				<-streamDone
			}
			var exit *ssh.ExitError
			result.ExitObserved = err == nil || errors.As(err, &exit)
			if err == nil {
				result.ExitCode = 0
			} else if exit != nil {
				result.ExitCode = exit.ExitStatus()
			}
		}
	}
	if !stop() {
		<-finished
	}
	if finishAuth != nil {
		finishAuth()
	}
	var sudoErr error
	var privilegedChildReady bool
	if auth != nil {
		for _, flush := range []func() error{outputControl.flush, control.flush, redactStdout.flush, redactStderr.flush} {
			if flushErr := flush(); err == nil {
				err = flushErr
			}
		}
		ready, authErr := auth.result()
		privilegedChildReady = ready
		if authErr != nil {
			sudoErr = boundaryError("auth", "sudo handshake", authErr)
			err = sudoErr
		} else if result.ExitObserved && !ready {
			err = boundaryError("auth", "sudo handshake", fmt.Errorf("sudo session exited before child readiness (status %d): %s", result.ExitCode, auth.pendingDetail()))
		}
	}
	if capture {
		result.Stdout, result.Stderr = stdout.String(), stderr.String()
		result.StdoutTruncated, result.StderrTruncated = stdout.Truncated(), stderr.Truncated()
	}
	// An observed exit remains evidence even if the outer budget expires while
	// final output is being drained. Never infer an exit from a local close.
	if cause := ctx.Err(); cause != nil {
		if sudoErr != nil && (c.config.Context == nil || c.config.Context.Err() == nil) && !errors.Is(context.Cause(ctx), ErrCommandTimeout) {
			return result, sudoErr
		}
		if errors.Is(context.Cause(ctx), ErrCommandTimeout) {
			cause = errors.Join(ErrCommandTimeout, cause)
		}
		if auth != nil && !privilegedChildReady && errors.Is(cause, context.DeadlineExceeded) {
			cause = fmt.Errorf("%s: %w", auth.pendingDetail(), cause)
		}
		return result, boundaryError("remote_io", "execute command", cause)
	}
	if stream != nil {
		if streamErr := stream.result(result); streamErr != nil {
			return result, streamErr
		}
	}
	if err == nil {
		result.ExitCode = 0
		return result, nil
	}
	var exit *ssh.ExitError
	if errors.As(err, &exit) {
		result.ExitCode = exit.ExitStatus()
		return result, nil
	}
	var missing *ssh.ExitMissingError
	if errors.As(err, &missing) {
		return result, boundaryError("exit_missing", "execute command", errors.Join(ErrNoExitStatus, err))
	}
	return result, c.transportError("remote_io", "execute command", err)
}

func (c *SSHClient) captureLimit() int {
	if c.config.MaxOutputBytes > 0 {
		return c.config.MaxOutputBytes
	}
	return MaxCaptureBytes
}

// ExecuteCommandWithOutput is the legacy combined-output adapter.
func (c *SSHClient) ExecuteCommandWithOutput() (string, error) {
	useSudo := (c.config.SudoPassword != "" || c.config.SudoPasswordSource != nil) && CommandAllowsSudoAutofill(c.config.Command)
	result, err := c.runConfiguredCommand(true, !useSudo, nil)
	if err != nil {
		return "", err
	}
	if result.ExitCode != 0 {
		return "", boundaryError("remote_exit", "execute command", fmt.Errorf("remote command exited with status %d: %s", result.ExitCode, result.Stderr))
	}
	output := result.Stdout
	if result.Stderr != "" {
		output += "\n--- STDERR ---\n" + result.Stderr
	}
	return output, nil
}

// ExecResult distinguishes a positive start acknowledgement from observed exit.
// A disconnect after Started does not prove remote termination or rollback.
type ExecResult struct {
	ExitCode        int
	Stdout          string
	Stderr          string
	StdoutTruncated bool
	StderrTruncated bool
	Started         bool
	ExitObserved    bool
	// StartAttempted without Started means the exec request may have reached
	// the peer but no positive acknowledgement was observed.
	StartAttempted bool
}

const MaxCaptureBytes = 10 << 20

var (
	ErrCommandTimeout = errors.New("command execution timed out")
	ErrNoExitStatus   = errors.New("remote command terminated without exit status")
)

type cappedBuffer struct {
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func newCappedBuffer(limit int) *cappedBuffer { return &cappedBuffer{limit: limit} }

func (c *cappedBuffer) Write(p []byte) (int, error) {
	if c.limit > 0 {
		remaining := c.limit - c.buf.Len()
		if remaining <= 0 {
			c.truncated = true
			return len(p), nil
		}
		if len(p) > remaining {
			if _, err := c.buf.Write(p[:remaining]); err != nil {
				return 0, err
			}
			c.truncated = true
			return len(p), nil
		}
	}
	return c.buf.Write(p)
}

func (c *cappedBuffer) String() string  { return c.buf.String() }
func (c *cappedBuffer) Truncated() bool { return c.truncated }

func sudoStdinCommand(command string) string {
	remainder, ok := leadingSudoRemainder(command)
	if !ok {
		return command
	}
	if remainder == "" {
		return "sudo -S -p ''"
	}
	return "sudo -S -p '' " + remainder
}
