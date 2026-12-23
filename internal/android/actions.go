package android

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"image/png"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

const DefaultLimit = 1 << 20

type Operation struct {
	UI           *UIRequest
	Action       string
	Args         []string
	Package      string
	Command      string
	Duration     time.Duration
	Lines, Limit int
	Replace      bool
}

type Result struct {
	Dispatched bool `json:"-"`

	UI        *UIResult         `json:"ui,omitempty"`
	Info      map[string]string `json:"info,omitempty"`
	Stdout    string            `json:"stdout,omitempty"`
	Stderr    string            `json:"stderr,omitempty"`
	ExitCode  *int              `json:"exit_code,omitempty"`
	Truncated bool              `json:"truncated,omitempty"`
	PID       int               `json:"pid,omitempty"`
	Component string            `json:"component,omitempty"`
	Path      string            `json:"path,omitempty"`
	Bytes     int64             `json:"bytes,omitempty"`
	Width     int               `json:"width,omitempty"`
	Height    int               `json:"height,omitempty"`
}

func (r *Result) record(out Output, err error) error {
	r.Stdout = string(out.Data)
	r.Stderr = out.Stderr
	r.ExitCode = &out.ExitCode
	r.Truncated = out.Truncated
	return err
}

func (c Client) info(ctx context.Context, r *Result) error {
	fields := []string{"ro.product.manufacturer", "ro.product.model", "ro.product.device", "ro.build.version.release", "ro.build.version.sdk", "ro.product.cpu.abi", "ro.build.version.security_patch"}
	script := "getprop " + strings.Join(fields, "; getprop ")
	out, err := c.Do(ctx, 8192, "shell", "-T", "-n", script)
	if err != nil {
		return r.record(out, err)
	}
	values := strings.Split(strings.TrimSuffix(strings.ReplaceAll(string(out.Data), "\r\n", "\n"), "\n"), "\n")
	if len(values) != len(fields) {
		return Fail("protocol", "unexpected getprop response")
	}
	r.Info = map[string]string{}
	for i, key := range []string{"manufacturer", "model", "device", "android_version", "sdk", "abi", "security_patch"} {
		r.Info[key] = strings.TrimSpace(values[i])
	}
	return nil
}

var componentPattern = regexp.MustCompile(`^[A-Za-z0-9_]+(\.[A-Za-z0-9_]+)*/[A-Za-z0-9_.$]+$`)

func (c Client) launch(ctx context.Context, pkg string, r *Result) error {
	out, err := c.Do(ctx, 8192, "shell", "-T", "-n", "cmd", "package", "resolve-activity", "--brief", "-a", "android.intent.action.MAIN", "-c", "android.intent.category.LAUNCHER", pkg)
	if err != nil {
		return r.record(out, err)
	}
	lines := strings.Split(strings.TrimSpace(string(out.Data)), "\n")
	component := strings.TrimSpace(lines[len(lines)-1])
	if !componentPattern.MatchString(component) || !strings.HasPrefix(component, pkg+"/") {
		return Fail("not_found", "package has no resolvable launcher activity")
	}
	r.Component = component
	out, err = c.Do(ctx, 64<<10, "shell", "-T", "-n", "am", "start", "-W", "-a", "android.intent.action.MAIN", "-c", "android.intent.category.LAUNCHER", "-n", "'"+component+"'")
	if err == nil && !strings.Contains(string(out.Data), "Status: ok") {
		err = Fail("launch_failed", "activity manager did not confirm launch")
	}
	return r.record(out, err)
}

func (c Client) logs(ctx context.Context, op Operation, r *Result) error {
	args := []string{"logcat", "-v", "threadtime"}
	if op.Action == "crash" {
		args = append(args, "-b", "crash")
	}
	if op.Package != "" {
		out, err := c.Do(ctx, 1024, "shell", "-T", "-n", "pidof", "-s", op.Package)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if out.ExitCode == 1 && len(out.Data) == 0 && out.Stderr == "" {
			return Fail("not_running", "no running process for package")
		}
		if err != nil {
			return r.record(out, err)
		}
		pid, err := strconv.Atoi(strings.TrimSpace(string(out.Data)))
		if err != nil || pid < 1 {
			return Fail("protocol", "unexpected pidof output")
		}
		r.PID = pid
		args = append(args, "--pid="+strconv.Itoa(pid))
	}
	if op.Duration == 0 {
		return r.record(c.Do(ctx, op.Limit, append(args, "-t", strconv.Itoa(op.Lines))...))
	}
	window, stop := context.WithTimeout(ctx, op.Duration)
	defer stop()
	out, err := c.Do(window, op.Limit, append(args, "-T", "1")...)
	if errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
		err = nil
		if out.Truncated {
			err = Fail("limit", "logcat output exceeded capture limit")
		}
		err = r.record(out, err)
		r.ExitCode = nil // the requested observation window expired
		return err
	}
	return r.record(out, err)
}

// Stage beside the destination. Publishing with a hard link fails if another
// process created the target while adb was running. Never follow a target link.
func (c Client) save(ctx context.Context, op Operation, r *Result) (err error) {
	dst := op.Args[len(op.Args)-1]
	if _, e := os.Lstat(dst); e == nil {
		return Fail("exists", "output already exists")
	} else if !os.IsNotExist(e) {
		return Fail("local_io", "cannot inspect output")
	}
	dir, err := os.MkdirTemp(filepath.Dir(dst), ".sshx-android-*")
	if err != nil {
		return Fail("local_io", "cannot stage output beside destination")
	}
	defer func() { err = errors.Join(err, os.RemoveAll(dir)) }()
	tmp := filepath.Join(dir, "data")
	if op.Action == "screenshot" {
		out, runErr := c.Do(ctx, 32<<20, "exec-out", "screencap", "-p")
		if runErr != nil {
			out.Data = nil
			return r.record(out, runErr)
		}
		cfg, decodeErr := png.DecodeConfig(bytes.NewReader(out.Data))
		if decodeErr != nil || cfg.Width > 16384 || cfg.Height > 16384 || int64(cfg.Width)*int64(cfg.Height) > 24000000 {
			return Fail("protocol", "invalid screenshot dimensions or PNG")
		}
		if _, decodeErr = png.Decode(bytes.NewReader(out.Data)); decodeErr != nil {
			return Fail("protocol", "incomplete PNG screenshot")
		}
		r.Width, r.Height = cfg.Width, cfg.Height
		if err = os.WriteFile(tmp, out.Data, 0600); err != nil {
			return Fail("local_io", "could not write screenshot")
		}
	} else {
		remote := op.Args[0]
		out, runErr := c.Do(ctx, 4096, "shell", "-T", "-n", "test", "-f", Quote(remote))
		if runErr != nil {
			if out.ExitCode == 1 && ctx.Err() == nil {
				return Fail("not_found", "expected one readable device file")
			}
			return r.record(out, runErr)
		}
		if err = r.record(c.Do(ctx, 64<<10, "pull", remote, tmp)); err != nil {
			return err
		}
	}
	st, err := os.Lstat(tmp)
	if err != nil || !st.Mode().IsRegular() || os.Chmod(tmp, 0600) != nil {
		return Fail("local_io", "expected a regular output file")
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err = os.Link(tmp, dst); err != nil {
		return Fail("local_io", "cannot create output without overwriting an existing file")
	}
	r.Path, r.Bytes = dst, st.Size()
	return nil
}

func Quote(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'" }

func (c Client) Execute(ctx context.Context, op Operation, r *Result) error {
	c.dispatched = &r.Dispatched
	switch op.Action {
	case "ui", "tap", "input", "wait", "swipe":
		return c.executeUI(ctx, op, r)
	case "info":
		return c.info(ctx, r)
	case "launch":
		return c.launch(ctx, op.Package, r)
	case "shell":
		return r.record(c.Do(ctx, op.Limit, "shell", "-T", "-n", "sh", "-c", Quote(op.Command)))
	case "logcat", "crash":
		return c.logs(ctx, op, r)
	case "battery":
		return r.record(c.Do(ctx, op.Limit, "shell", "-T", "-n", "dumpsys", "battery"))
	case "memory":
		return r.record(c.Do(ctx, op.Limit, "shell", "-T", "-n", "dumpsys", "meminfo", op.Package))
	case "screenshot", "pull":
		return c.save(ctx, op, r)
	case "push", "install":
		src, err := filepath.Abs(op.Args[0])
		if err != nil {
			return Fail("local_io", "cannot resolve source path")
		}
		st, err := os.Stat(src)
		if err != nil || !st.Mode().IsRegular() {
			return Fail("local_io", "source must be a regular local file")
		}
		if op.Action == "push" {
			if err = r.record(c.Do(ctx, 64<<10, "push", src, op.Args[1])); err == nil {
				r.Bytes = st.Size()
			}
			return err
		}
		args := []string{"install"}
		if op.Replace {
			args = append(args, "-r")
		} else {
			args = append(args, "-R")
		}
		if err = r.record(c.Do(ctx, 64<<10, append(args, src)...)); err != nil {
			return err
		}
		if !installConfirmed(r.Stdout) {
			return Fail("install_failed", "package manager did not confirm installation")
		}
		return nil
	}
	return fmt.Errorf("unknown Android action %q", op.Action)
}

// Incremental installs can print timing information after the status line.
func installConfirmed(output string) bool {
	return slices.Contains(strings.FieldsFunc(output, func(c rune) bool { return c == '\r' || c == '\n' }), "Success")
}
