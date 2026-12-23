// Package android drives the local Android platform-tools client. Device
// commands always carry an explicit serial, even with only one phone online.
package android

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

const DefaultPort = 5037

type Profile struct {
	Port    int    `json:"adb_port"`
	Name    string `json:"name"`
	Serial  string `json:"serial"`
	Model   string `json:"model,omitempty"`
	Product string `json:"product,omitempty"`
}

type Device struct {
	Serial      string `json:"serial"`
	State       string `json:"state"`
	Model       string `json:"model,omitempty"`
	Product     string `json:"product,omitempty"`
	TransportID string `json:"transport_id,omitempty"`
}

type Failure struct{ Kind, Message string }

func (e *Failure) Error() string  { return e.Message }
func Fail(kind, msg string) error { return &Failure{kind, msg} }

func ParseDevices(data string) ([]Device, error) {
	devices := []Device{}
	header := false
	for _, line := range strings.Split(data, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if line == "List of devices attached" {
			header = true
			continue
		}
		f := strings.Fields(line)
		if !header || len(f) < 2 {
			return nil, Fail("protocol", "unexpected adb devices output")
		}
		d := Device{Serial: f[0], State: f[1]}
		if f[1] == "no" {
			d.State = "permission"
		}
		for _, field := range f[2:] {
			k, v, _ := strings.Cut(field, ":")
			switch k {
			case "model":
				d.Model = v
			case "product":
				d.Product = v
			case "transport_id":
				d.TransportID = v
			}
		}
		devices = append(devices, d)
	}
	if !header {
		return nil, Fail("protocol", "missing adb devices header")
	}
	return devices, nil
}

func (p Profile) Resolve(devices []Device) (Device, error) {
	var found Device
	for _, d := range devices {
		if d.Serial != p.Serial {
			continue
		}
		if found.Serial != "" {
			return Device{}, Fail("ambiguous", "multiple transports have this serial")
		}
		found = d
	}
	switch found.State {
	case "":
		return found, Fail("not_found", "device not listed by local adb")
	case "unauthorized":
		return found, Fail("unauthorized", "unlock the phone and authorize USB debugging")
	case "offline":
		return found, Fail("offline", "device is offline")
	case "permission":
		return found, Fail("permission", "no USB access for this user")
	case "device":
	default:
		return found, Fail("unavailable", "device is not in normal adb mode")
	}
	if (p.Model != "" && found.Model != p.Model) || (p.Product != "" && found.Product != p.Product) {
		return found, Fail("identity_changed", "saved model or product differs from connected device")
	}
	return found, nil
}

type Client struct {
	Port   int
	Path   string
	Serial string

	// Set on the value copy inside Execute. Starting the local process can
	// establish an attempt, never a device acknowledgement.
	dispatched *bool
}

func Locate() (Client, error) {
	if path, err := exec.LookPath("adb"); err == nil {
		return Client{Path: path}, nil
	}
	for _, key := range []string{"ANDROID_HOME", "ANDROID_SDK_ROOT"} {
		if root := os.Getenv(key); filepath.IsAbs(root) {
			if path, err := exec.LookPath(filepath.Join(root, "platform-tools", "adb")); err == nil {
				return Client{Path: path}, nil
			}
		}
	}
	return Client{}, Fail("adb_missing", "install Android SDK Platform-Tools and put adb on PATH or set ANDROID_HOME")
}

// Discard the tail without closing adb's pipe early or retaining unlimited data.
type capture struct {
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (b *capture) Write(p []byte) (int, error) {
	n := min(len(p), b.limit-b.buf.Len())
	b.truncated = b.truncated || n < len(p)
	if _, err := b.buf.Write(p[:n]); err != nil {
		return 0, err
	}
	return len(p), nil
}

type Output struct {
	Data      []byte
	Stderr    string
	ExitCode  int
	Truncated bool
}

// Use only the selected local server. A user's remote ADB endpoint, default serial
// or log filters must never change the destination or meaning of this command.
func localEnv() []string {
	var env []string
	for _, v := range os.Environ() {
		k, _, _ := strings.Cut(v, "=")
		switch strings.ToUpper(k) {
		case "ADB_SERVER_SOCKET", "ANDROID_ADB_SERVER_ADDRESS", "ANDROID_ADB_SERVER_PORT", "ANDROID_SERIAL", "ANDROID_LOG_TAGS", "ADB_TRACE":
		default:
			env = append(env, v)
		}
	}
	return env
}

func (c Client) run(ctx context.Context, limit int, args ...string) (Output, error) {
	return c.runWithInput(ctx, limit, nil, args...)
}

func (c Client) runWithInput(ctx context.Context, limit int, input []byte, args ...string) (Output, error) {
	if c.Port != 0 {
		args = append([]string{"-P", strconv.Itoa(c.Port)}, args...)
	}
	cmd := exec.CommandContext(ctx, c.Path, args...) // #nosec G204 -- platform-tools executable, distinct argv, no host shell
	cmd.Env = localEnv()
	if input != nil {
		cmd.Stdin = bytes.NewReader(input)
	}
	cmd.WaitDelay = time.Second
	out, diag := &capture{limit: limit}, &capture{limit: 64 << 10}
	cmd.Stdout, cmd.Stderr = out, diag
	err := cmd.Run()
	if c.dispatched != nil && cmd.Process != nil {
		*c.dispatched = true
	}
	r := Output{Data: out.buf.Bytes(), Stderr: diag.buf.String(), Truncated: out.truncated || diag.truncated}
	if cmd.ProcessState != nil {
		r.ExitCode = cmd.ProcessState.ExitCode()
	} else {
		r.ExitCode = -1
	}
	if ctx.Err() != nil {
		return r, ctx.Err()
	}
	if err != nil {
		var exit *exec.ExitError
		if !errors.As(err, &exit) {
			return r, Fail("adb_error", "could not run adb")
		}
		return r, Fail("adb_exit", fmt.Sprintf("adb exited with status %d", r.ExitCode))
	}
	if r.Truncated {
		return r, Fail("limit", "adb output exceeded capture limit")
	}
	return r, nil
}

func (c Client) Version(ctx context.Context) (string, error) {
	out, err := c.run(ctx, 8192, "version")
	return strings.TrimSpace(string(out.Data)), err
}

func (c Client) Devices(ctx context.Context) ([]Device, error) {
	out, err := c.run(ctx, 1<<20, "devices", "-l")
	if err != nil {
		return nil, err
	}
	return ParseDevices(string(out.Data))
}

func (c Client) Do(ctx context.Context, limit int, args ...string) (Output, error) {
	if c.Serial == "" {
		return Output{}, Fail("config", "missing device serial")
	}
	return c.run(ctx, limit, append([]string{"-s", c.Serial}, args...)...)
}

// ListeningPorts is a diagnostic hint only. Never connect to another server
// automatically or restart any existing adb process.
func ListeningPorts(ctx context.Context) []int {
	cmd := exec.CommandContext(ctx, "lsof", "-nP", "-a", "-c", "adb", "-iTCP", "-sTCP:LISTEN", "-Fpcn")
	data, err := cmd.Output()
	if err != nil {
		return nil
	}
	var ports []int
	adb := false
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "c") {
			adb = line == "cadb"
		}
		if !adb {
			continue
		}
		if s, ok := strings.CutPrefix(line, "n127.0.0.1:"); ok {
			if port, parseErr := strconv.Atoi(s); parseErr == nil {
				ports = append(ports, port)
			}
		}
	}
	slices.Sort(ports)
	return slices.Compact(ports)
}
