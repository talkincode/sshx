package console

import (
	"bufio"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
	"unicode"
)

//go:embed bridge.py
var bridge string

// The only variable in the shell command is the embedded source length.
// Neither device names nor serial bytes are ever passed to a remote shell.
func RemoteCommand() string {
	return fmt.Sprintf("exec python3 -I -u -c 'import sys;exec(sys.stdin.buffer.read(%d))'", len(bridge))
}

var (
	ErrBridge      = errors.New("cannot start serial bridge (requires Python 3 on Linux or macOS and a clean SSH exec stream)")
	ErrProtocol    = errors.New("invalid SSH serial bridge response")
	ErrUnsupported = errors.New("remote platform or serial speed unsupported")
	ErrRemoteIO    = errors.New("remote serial I/O failed")
)

type event struct {
	Version              int
	Ports                []Port
	Ready, Alive, Closed bool
	Sent                 *int
	Data                 []byte
	Error                string
}

func (e event) failure() error {
	switch e.Error {
	case "":
		return nil
	case "busy":
		return ErrBusy
	case "permission":
		return os.ErrPermission
	case "not_found":
		return ErrMissing
	case "timeout":
		return context.DeadlineExceeded
	case "unsupported":
		return ErrUnsupported
	case "disconnected":
		return ErrDisconnected
	case "remote_io":
		return ErrRemoteIO
	default:
		return ErrProtocol
	}
}

type remoteDevice struct {
	enc      *json.Encoder
	events   chan event
	rest     []byte
	ping     time.Time
	watchdog *time.Timer
}

func (d *remoteDevice) scan(ctx context.Context, out io.Reader) {
	defer close(d.events)
	sc := bufio.NewScanner(out)
	sc.Buffer(nil, 2<<20)
	for sc.Scan() {
		var e event
		if json.Unmarshal(sc.Bytes(), &e) != nil || len(e.Data) > 8192 {
			e = event{Error: "protocol"}
		}
		select {
		case d.events <- e:
		case <-ctx.Done():
			return
		}
	}
}

func (d *remoteDevice) next() (event, error) {
	e, ok := <-d.events
	if !ok {
		return e, ErrDisconnected
	}
	return e, e.failure()
}

func (d *remoteDevice) Write(b []byte) (int, error) {
	if err := d.enc.Encode(b); err != nil {
		return 0, ErrDisconnected
	}
	return len(b), nil
}

func (d *remoteDevice) Read(b []byte) (int, error) {
	if time.Now().After(d.ping) {
		if err := d.enc.Encode(""); err != nil {
			return 0, ErrDisconnected
		}
		d.ping = time.Now().Add(5 * time.Second)
	}
	if len(d.rest) == 0 {
		select {
		case e, ok := <-d.events:
			if !ok {
				return 0, ErrDisconnected
			}
			if err := e.failure(); err != nil {
				return 0, err
			}
			d.watchdog.Reset(20 * time.Second)
			if e.Alive {
				return 0, nil
			}
			if len(e.Data) == 0 {
				return 0, ErrProtocol
			}
			d.rest = e.Data
		case <-time.After(20 * time.Millisecond):
			return 0, nil
		}
	}
	n := copy(b, d.rest)
	d.rest = d.rest[n:]
	return n, nil
}

// RunRemote owns stdin. Its caller closes the SSH connection on cancellation
// or watchdog expiry, including while a channel write is blocked.
func RunRemote(ctx context.Context, in io.WriteCloser, out io.Reader, watchdog *time.Timer, p *Profile, op Operation, r *Result) (ports []Port, err error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	d := &remoteDevice{enc: json.NewEncoder(in), events: make(chan event, 8), watchdog: watchdog}
	go d.scan(ctx, out)
	defer func() { err = d.finish(in, err) }()
	if _, err = io.WriteString(in, bridge); err != nil {
		return nil, ErrBridge
	}
	hello, err := d.next()
	if errors.Is(err, ErrDisconnected) || errors.Is(err, ErrProtocol) {
		return nil, ErrBridge
	}
	if err != nil {
		return nil, err
	}
	if hello.Version != 1 || hello.Ports == nil {
		return nil, ErrProtocol
	}
	// Paths and numeric IDs are also printed in human-readable inventories.
	for _, v := range hello.Ports {
		if v.Path == "" || strings.IndexFunc(v.Path+v.VID+v.PID, unicode.IsControl) >= 0 {
			return nil, ErrProtocol
		}
	}
	ports = hello.Ports
	if op.Action == "list" {
		return ports, nil
	}
	idx, err := p.Select(ports, op.Action)
	if err != nil || op.Action == "add" {
		return ports, err
	}
	if err = p.Validate(); err != nil {
		return ports, err
	}
	if op.Action == "open" && !interactiveOK() {
		return ports, ErrTTY
	}
	if op.Action != "request" && len(op.Send) > 0 {
		return ports, ErrProtocol
	}
	start := time.Now()
	defer func() { r.DurationMS = time.Since(start).Milliseconds() }()
	if err = d.enc.Encode(map[string]any{"index": idx, "baud": p.Baud, "framing": p.Framing, "size": len(op.Send), "interactive": op.Action == "open"}); err != nil {
		return ports, ErrDisconnected
	}
	ready, err := d.next()
	if err != nil {
		return ports, err
	}
	if !ready.Ready {
		return ports, ErrProtocol
	}
	r.Opened = true
	d.ping = time.Now().Add(5 * time.Second)
	watchdog.Reset(20 * time.Second)
	if op.Action == "open" {
		return ports, interactive(ctx, d, r)
	}
	if len(op.Send) > 0 {
		if err = ctx.Err(); err != nil {
			return ports, err
		}
		if err = d.request(&op, r); err != nil {
			return ports, err
		}
	}
	return ports, exchange(ctx, d, op, r)
}

// A normal completion requires confirmation after termios restore and close.
func (d *remoteDevice) finish(in io.Closer, err error) error {
	d.watchdog.Reset(5 * time.Second)
	closeErr := in.Close()
	for e := range d.events {
		if failure := e.failure(); failure != nil {
			return errors.Join(err, failure)
		}
		if e.Closed && closeErr == nil {
			return err
		}
	}
	if err != nil {
		return err
	}
	return ErrDisconnected
}

// No replay after handing bytes to SSH, even if the driver's ack is lost.
func (d *remoteDevice) request(op *Operation, r *Result) error {
	sentAt := time.Now()
	d.watchdog.Reset(min(op.Timeout, 30*time.Second))
	r.WriteUncertain = true
	if _, err := d.Write(op.Send); err != nil {
		return err
	}
	ack, err := d.next()
	if ack.Sent != nil && *ack.Sent >= 0 && *ack.Sent <= len(op.Send) && !errors.Is(err, ErrProtocol) {
		r.Sent = *ack.Sent
		r.WriteUncertain = false
	}
	if err != nil {
		return err
	}
	if r.Sent != len(op.Send) {
		return ErrProtocol
	}
	op.Send = nil
	op.Timeout -= time.Since(sentAt)
	d.watchdog.Reset(20 * time.Second)
	return nil
}
