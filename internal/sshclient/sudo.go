package sshclient

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"
)

type sudoFrame int

const (
	sudoPrompt sudoFrame = iota + 1
	sudoHandoff
	sudoReady
)

// sudoExchange gates two consumers of SSH stdin. Between sudo and the command,
// a fixed wrapper reads and validates a separate handoff line. Leftover auth
// bytes stop the wrapper rather than becoming the command's stdin. The sender
// waits for the wrapper's acknowledgement before sending any application data.
type sudoExchange struct {
	prompt, handoff, ready string
	password               string
	payload                io.Reader
	passwordSource         func() (string, error)
	events                 chan sudoFrame
	stop                   chan struct{}
	done                   chan struct{}
	mu                     sync.Mutex
	err                    error
	frame                  sudoFrame
	sentPassword           string
	handoffSent            bool
	abort                  func()
}

func (c *SSHClient) executeSudo(command string, payload io.Reader, capture bool) (ExecResult, error) {
	return c.executeSudoInput(command, payload, capture, nil)
}

func (c *SSHClient) executeSudoInput(command string, payload io.Reader, capture bool, stream *commandStream) (ExecResult, error) {
	var nonce [24]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return ExecResult{ExitCode: -1}, err
	}
	id := hex.EncodeToString(nonce[:])
	auth := &sudoExchange{
		prompt: "SSHX_SUDO_PROMPT_" + id, handoff: "SSHX_SUDO_HANDOFF_" + id, ready: "SSHX_SUDO_READY_" + id,
		password: c.config.SudoPassword, payload: payload, passwordSource: c.config.SudoPasswordSource,
		events: make(chan sudoFrame, 3), stop: make(chan struct{}), done: make(chan struct{}),
		abort: func() { _ = c.Close() }, //nolint:errcheck // abort owns the transport
	}
	wrapped, err := sudoReadyCommand(command, auth.prompt, auth.handoff, auth.ready)
	if err != nil {
		return ExecResult{ExitCode: -1}, boundaryError("config", "prepare sudo", err)
	}
	return c.executeSession(wrapped, nil, capture, false, auth, stream)
}

func (s *sudoExchange) failure(err error) {
	s.mu.Lock()
	if s.err == nil {
		s.err = err
	}
	s.mu.Unlock()
	s.abort()
}
func (s *sudoExchange) result() (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.frame == sudoReady, s.err
}

func (s *sudoExchange) pendingDetail() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case s.frame == sudoHandoff:
		return "sudo child did not acknowledge the input handoff; application input was withheld"
	case s.sentPassword != "":
		return "no child handoff after sending the sudo credential; check authentication and sudo policy"
	case s.frame == sudoPrompt:
		return "sudo requested a credential but the conversation did not finish"
	default:
		return "no sudo prompt or child handoff was observed; check the sudo policy and control stderr"
	}
}

func (s *sudoExchange) start(w io.WriteCloser, stream *commandStream) {
	go func() {
		defer close(s.done)
		defer func() { _ = w.Close() }() //nolint:errcheck // EOF is best-effort after send/abort
		timer := time.NewTimer(30 * time.Second)
		defer timer.Stop()
		for {
			select {
			case <-s.stop:
				return
			case <-timer.C:
				s.failure(fmt.Errorf("sudo readiness handshake timed out: %s", s.pendingDetail()))
				return
			case frame := <-s.events:
				select {
				case <-s.stop:
					return
				default:
				}
				switch frame {
				case sudoPrompt:
					password := s.password
					var resolveErr error
					if password == "" && s.passwordSource != nil {
						password, resolveErr = s.passwordSource()
					}
					select {
					case <-s.stop:
						return
					default:
					}
					s.mu.Lock()
					// A delayed keyring lookup cannot authorize writing to a
					// child that has already announced the handoff.
					if s.frame != sudoPrompt || s.err != nil {
						s.mu.Unlock()
						continue
					}
					valid := password != "" && !strings.ContainsAny(password, "\x00\r\n")
					if resolveErr == nil && valid {
						// Install the exact-byte redactor before the peer can echo anything.
						s.sentPassword = password
					}
					s.mu.Unlock()
					if resolveErr != nil {
						s.failure(fmt.Errorf("resolve sudo password: %w", resolveErr))
						return
					}
					if !valid {
						s.failure(fmt.Errorf("sudo requested a credential, but no valid single-line password is available"))
						return
					}
					if _, err := io.WriteString(w, password+"\n"); err != nil {
						s.failure(fmt.Errorf("send sudo authentication: %w", err))
						return
					}
				case sudoHandoff:
					s.mu.Lock()
					s.handoffSent = true
					s.mu.Unlock()
					if _, err := io.WriteString(w, s.handoff+"\n"); err != nil {
						s.failure(fmt.Errorf("send sudo input handoff: %w", err))
						return
					}
				case sudoReady:
					timer.Stop()
					if stream != nil {
						stream.send(w)
					} else if s.payload != nil {
						if _, err := io.Copy(w, s.payload); err != nil {
							s.failure(boundaryError("remote_io", "send sudo payload", err))
						}
					}
					return
				}
			}
		}
	}()
}

func (s *sudoExchange) observe(frame sudoFrame, passive bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return s.err
	}
	switch frame {
	case sudoPrompt:
		if passive {
			return fmt.Errorf("sudo prompt reached stdout; preserve the sudo control stderr")
		}
		if s.frame != 0 {
			return fmt.Errorf("sudo authentication was rejected (repeated or unexpected prompt)")
		}
	case sudoHandoff:
		if s.frame >= sudoHandoff {
			return fmt.Errorf("unexpected sudo input handoff")
		}
	case sudoReady:
		if s.frame != sudoHandoff || !s.handoffSent {
			return fmt.Errorf("sudo child acknowledged readiness without completing the input handoff")
		}
	}
	s.frame = frame
	s.events <- frame
	return nil
}

func (s *sudoExchange) credentialForRedaction() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sentPassword
}

// sudoControlWriter strips only session-owned framing, including markers split
// across SSH packets. The stdout side acknowledges readiness for commands
// with merged streams, but accepts password prompts only on stderr.
type sudoControlWriter struct {
	dst     io.Writer
	auth    *sudoExchange
	pending []byte
	ready   bool
	passive bool
}

func (w *sudoControlWriter) Write(p []byte) (int, error) {
	n := len(p)
	if w.ready {
		return w.dst.Write(p)
	}
	w.pending = append(w.pending, p...)
	markers := [...]string{w.auth.prompt, w.auth.handoff, w.auth.ready}
	for len(w.pending) > 0 {
		pos, frame, markerLen := -1, sudoFrame(0), 0
		for i, marker := range markers {
			if at := bytes.Index(w.pending, []byte(marker)); at >= 0 && (pos < 0 || at < pos) {
				pos, frame, markerLen = at, sudoFrame(i+1), len(marker)
			}
		}
		if pos >= 0 {
			if _, err := w.dst.Write(w.pending[:pos]); err != nil {
				return 0, err
			}
			w.pending = w.pending[pos+markerLen:]
			if err := w.auth.observe(frame, w.passive); err != nil {
				// Discard the remainder of a rejected control message rather
				// than flushing unexpected protocol data as command output.
				w.pending = nil
				w.auth.failure(err)
				return 0, err
			}
			if frame == sudoReady {
				w.ready = true
				_, err := w.dst.Write(w.pending)
				w.pending = nil
				return n, err
			}
			continue
		}
		keep := 0
		for _, marker := range markers {
			keep = max(keep, suffixPrefixLen(w.pending, marker))
		}
		if _, err := w.dst.Write(w.pending[:len(w.pending)-keep]); err != nil {
			return 0, err
		}
		w.pending = append([]byte(nil), w.pending[len(w.pending)-keep:]...)
		break
	}
	return n, nil
}
func (w *sudoControlWriter) flush() error {
	_, err := w.dst.Write(w.pending)
	w.pending = nil
	return err
}

// sudoOutputRedactor runs before both streaming and bounded capture, and only
// masks the exact credential actually sent in this session. Keep a possible
// prefix until the next write so a packet boundary cannot defeat masking.
type sudoOutputRedactor struct {
	dst     io.Writer
	auth    *sudoExchange
	pending []byte
}

func (w *sudoOutputRedactor) Write(p []byte) (int, error) {
	secret := w.auth.credentialForRedaction()
	if secret == "" {
		return w.dst.Write(p)
	}
	data := p
	if len(w.pending) != 0 {
		data = append(w.pending, p...)
	}
	for {
		at := bytes.Index(data, []byte(secret))
		if at < 0 {
			break
		}
		if _, err := w.dst.Write(data[:at]); err != nil {
			return 0, err
		}
		if _, err := io.WriteString(w.dst, "<redacted>"); err != nil {
			return 0, err
		}
		data = data[at+len(secret):]
	}
	keep := suffixPrefixLen(data, secret)
	if _, err := w.dst.Write(data[:len(data)-keep]); err != nil {
		return 0, err
	}
	w.pending = append(w.pending[:0], data[len(data)-keep:]...)
	return len(p), nil
}

func (w *sudoOutputRedactor) flush() error {
	_, err := w.dst.Write(w.pending)
	w.pending = nil
	return err
}

func suffixPrefixLen(data []byte, needle string) int {
	for n := min(len(data), len(needle)-1); n > 0; n-- {
		if bytes.Equal(data[len(data)-n:], []byte(needle[:n])) {
			return n
		}
	}
	return 0
}

// Preserve the original command's quoting, expansions, pipes and redirections:
// the wrapper executes argv, not a second parse of the user's command text.
// Only the leading sudo options are parsed. Ambiguous shell/login modes fail
// closed rather than accidentally changing the effective privilege boundary.
func sudoReadyCommand(command, prompt, handoff, ready string) (string, error) {
	options, rest, nonInteractive, err := sudoCommandParts(command)
	if nonInteractive {
		return "", fmt.Errorf("explicit noninteractive sudo cannot use credential injection")
	}
	if err != nil {
		return "", err
	}
	return "sudo " + strings.Join(options, " ") + " -S -p '" + prompt + "' -- sh -c '" + sudoInputGuard(handoff, ready) + "' sh " + rest, nil
}

func sudoInputGuard(handoff, ready string) string {
	// This code is supplied via -c (not stdin). A leftover credential can be
	// read by the guard, but is never passed to the command as executable or
	// application data. Disable shell tracing before reading any input.
	return `set +x; printf %s ` + handoff + ` >&2 && IFS= read -r sshx_input && [ "$sshx_input" = ` + handoff + ` ] && printf %s ` + ready + ` >&2 || exit 1; unset sshx_input; exec "$@"`
}

// CommandAllowsSudoAutofill excludes explicit -n/--non-interactive requests.
// Those must reach sudo verbatim, without a password lookup or shell wrapper.
func CommandAllowsSudoAutofill(command string) bool {
	if !CommandUsesSudo(command) {
		return false
	}
	_, _, nonInteractive, err := sudoCommandParts(command)
	if err != nil {
		// Unsupported credential-wrapper options must fail closed in
		// sudoReadyCommand, not accidentally fall through to unwrapped sudo.
		return true
	}
	return !nonInteractive
}

func sudoCommandParts(command string) (options []string, rest string, nonInteractive bool, err error) {
	rest, ok := leadingSudoRemainder(command)
	if !ok {
		return nil, "", false, fmt.Errorf("expected leading sudo")
	}
	for strings.HasPrefix(strings.TrimSpace(rest), "-") {
		token, tail, err := sudoWord(rest)
		if err != nil {
			return nil, "", false, err
		}
		rest = tail
		if token == "--" {
			break
		}
		switch token {
		case "-S", "--stdin":
			continue
		case "-p", "--prompt":
			_, rest, err = sudoWord(rest)
			if err != nil {
				return nil, "", false, err
			}
			continue
		case "-u", "--user", "-g", "--group", "-h", "--host", "-D", "--chdir":
			value, next, e := sudoWord(rest)
			if e != nil {
				return nil, "", false, e
			}
			options = append(options, token, value)
			rest = next
		case "-n", "--non-interactive":
			return nil, "", true, nil
		case "-H", "--set-home", "-E", "--preserve-env", "-k", "--reset-timestamp":
			options = append(options, token)
		default:
			if strings.HasPrefix(token, "--prompt=") {
				continue
			}
			if strings.HasPrefix(token, "--user=") || strings.HasPrefix(token, "--group=") || strings.HasPrefix(token, "--preserve-env=") || strings.HasPrefix(token, "-u") && len(token) > 2 || strings.HasPrefix(token, "-g") && len(token) > 2 {
				options = append(options, token)
			} else {
				return nil, "", false, fmt.Errorf("sudo option %q is not supported for credential injection; use an explicit sudo command without shell/login mode", token)
			}
		}
	}
	rest = strings.TrimSpace(rest)
	if rest == "" {
		return nil, "", false, fmt.Errorf("sudo requires an explicit noninteractive command")
	}
	return options, rest, false, nil
}

// Return one shell word verbatim, retaining quoted option values. Expansions
// and shell control operators are not accepted in the sudo option prefix.
func sudoWord(s string) (string, string, error) {
	s = strings.TrimSpace(s)
	quote := byte(0)
	escaped := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if escaped {
			escaped = false
			continue
		}
		if ch == '\\' && quote != '\'' {
			escaped = true
			continue
		}
		if quote != 0 {
			if ch == quote {
				quote = 0
			}
			continue
		}
		if ch == '\'' || ch == '"' {
			quote = ch
			continue
		}
		if strings.ContainsRune("$`;|&<>()\r\n", rune(ch)) {
			return "", "", fmt.Errorf("unsupported shell syntax in sudo option")
		}
		if ch == ' ' || ch == '\t' {
			return s[:i], s[i+1:], nil
		}
	}
	if s == "" || quote != 0 || escaped {
		return "", "", fmt.Errorf("missing or malformed sudo option value")
	}
	return s, "", nil
}
