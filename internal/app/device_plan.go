package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"maps"
	"os"
	"path/filepath"
	"strconv"

	"github.com/talkincode/sshx/internal/android"
	"github.com/talkincode/sshx/internal/console"
	"github.com/talkincode/sshx/internal/execution"
	"github.com/talkincode/sshx/internal/sshclient"
)

// Device identity lives in inputs. Targets describe only actual SSH sessions,
// including the ordered jump chain for Serial over SSH.
func (r *deviceReply) devicePlan(channel string) *execution.Plan {
	return &execution.Plan{
		Action: channel + "." + r.Action, Risk: r.Risk, Effects: r.Effects,
		Inputs: map[string]string{"channel": channel},
	}
}

func (r *deviceReply) admit(c *sshclient.Config, plan *execution.Plan) error {
	r.Phase = execution.PhaseAdmission
	if r.Action == "add" || r.Action == "remove" {
		path, err := GetSettingsPath()
		if err != nil {
			return err
		}
		plan.Inputs["settings_sha256"] = execution.Digest([]byte(path))
	}
	if err := plan.Seal(); err != nil {
		return err
	}
	r.PlanHash, r.Risk, r.Effects = plan.PlanHash, plan.Risk, plan.Effects
	c.PlanHash, c.Risk = plan.PlanHash, string(plan.Risk)
	if r.DryRun {
		r.Plan = plan
	}
	if err := plan.CheckExpected(c.ExpectPlan); err != nil {
		return err
	}
	r.Phase = execution.PhaseResolve
	return nil
}

func (r *consoleReply) admitConsole(c *sshclient.Config, p console.Profile, op console.Operation) error {
	plan := r.devicePlan("console")
	in := plan.Inputs
	in["transport"] = "local"
	if p.On != "" {
		in["ssh_host"] = p.On
	}
	if r.Transport == "ssh" {
		in["transport"] = "ssh"
		maps.Copy(in, planInputs(c))
		plan.Targets = []execution.PlanTarget{publicPlanTarget(c, p.On, "target", plan)}
		// publicPlanTarget pins the trust snapshot and signer for bound hops.
		for _, hop := range c.JumpChain {
			if hop != nil {
				hop.ExpectPlan = c.ExpectPlan
			}
		}
		if via := appendJumpPlanTargets(plan, c); via != "" {
			in["via"] = via
		}
		if plan.Effects.Privileged {
			plan.Risk = execution.RiskPrivileged
		}
	}
	if op.Action != "list" {
		in["alias"], in["path"] = p.Name, p.Port.Path
		in["vid"], in["pid"], in["interface"] = p.Port.VID, p.Port.PID, p.Port.Interface
		in["product"] = p.Port.Product
		if p.Port.Serial != "" {
			in["serial_sha256"] = execution.Digest([]byte(p.Port.Serial))
		}
		in["baud"], in["framing"] = strconv.Itoa(p.Baud), p.Framing
	}
	switch op.Action {
	case "open":
		plan.Unresolved = append(plan.Unresolved, "interactive serial input cannot be bound")
	case "capture", "expect", "request":
		if p.Port.Serial == "" {
			plan.Unresolved = append(plan.Unresolved, "use a saved console with a unique USB serial number")
		}
		in["timeout_ns"] = strconv.FormatInt(int64(op.Timeout), 10)
		in["max_bytes"] = strconv.Itoa(op.Limit)
		if len(op.Send) > 0 {
			in["payload_sha256"] = execution.Digest(op.Send)
			in["payload_bytes"] = strconv.Itoa(len(op.Send))
			in["length_prefix"], in["read_bytes"] = op.LengthPrefix, strconv.Itoa(op.Exact)
		}
		if len(op.Match) > 0 {
			in["match_sha256"] = execution.Digest(op.Match)
		}
	}
	return r.admit(c, plan)
}

func (r *androidReply) admitAndroid(ctx context.Context, c *sshclient.Config, p android.Profile, cmd *androidCommand) (func() error, error) {
	plan := r.devicePlan("android")
	in := plan.Inputs
	in["adb_port"] = strconv.Itoa(p.Port)
	if p.Serial != "" || p.Name != "" {
		in["alias"], in["model"], in["product"] = p.Name, p.Model, p.Product
		in["serial_sha256"] = execution.Digest([]byte(p.Serial))
	}
	in["timeout_ns"] = strconv.FormatInt(int64(cmd.Timeout), 10)
	in["package"] = cmd.Package
	in["max_bytes"] = strconv.Itoa(cmd.Limit)
	if cmd.UI != nil {
		if cmd.Stdin {
			st, err := os.Stdin.Stat()
			if err != nil || st.Mode()&os.ModeCharDevice != 0 {
				if !r.DryRun && c.ExpectPlan == "" {
					return nil, android.Fail("config", "--stdin requires a pipe or file")
				}
				plan.Unresolved = append(plan.Unresolved, "supply --stdin from a pipe or file for preview")
			} else {
				cmd.UI.Value, err = readAndroidStdin(ctx, os.Stdin)
				if err != nil {
					return nil, err
				}
			}
		}
		// Hash the same normalized selectors, text, coordinates and timing
		// fields that are passed to the UI helper, including piped input.
		data, err := json.Marshal(cmd.UI)
		if err != nil {
			return nil, err
		}
		in["ui_sha256"] = execution.Digest(data)
		in["clear"] = strconv.FormatBool(cmd.Clear)
	}
	var cleanup func() error
	switch cmd.Action {
	case "shell":
		in["command_sha256"] = execution.Digest([]byte(cmd.Command))
	case "logcat", "crash":
		in["duration_ns"] = strconv.FormatInt(int64(cmd.Duration), 10)
		in["lines"] = strconv.Itoa(cmd.Lines)
	case "pull", "screenshot":
		if cmd.Action == "pull" {
			in["remote_path"] = cmd.Args[0]
		}
		dst, err := filepath.Abs(cmd.Args[len(cmd.Args)-1])
		if err != nil {
			return nil, err
		}
		in["local_destination"] = dst
		if c.ExpectPlan != "" {
			cmd.Args[len(cmd.Args)-1] = dst
		}
	case "install", "push":
		if cmd.Action == "push" {
			in["remote_path"] = cmd.Args[1]
		} else {
			in["replace"] = strconv.FormatBool(cmd.Replace)
		}
		var err error
		cleanup, err = prepareAndroidFile(ctx, cmd, plan, !r.DryRun && c.ExpectPlan != "")
		if err != nil {
			return cleanup, err
		}
	}
	return cleanup, r.admit(c, plan)
}

// ADB consumes a pathname later, after device discovery. Hash and snapshot
// the same stream, preserving the basename for APKs and push into directories.
func prepareAndroidFile(ctx context.Context, cmd *androidCommand, plan *execution.Plan, snapshot bool) (func() error, error) {
	path, err := filepath.Abs(cmd.Args[0])
	if err != nil {
		return nil, err
	}
	st, err := os.Stat(path)
	if err != nil || !st.Mode().IsRegular() {
		return nil, android.Fail("local_io", "source must be a regular local file")
	}
	src, err := os.Open(path) // #nosec G304 -- explicit local APK or push source.
	if err != nil {
		return nil, err
	}
	defer func() { _ = src.Close() }() //nolint:errcheck // read-only source
	hash := sha256.New()
	var dst io.Writer = hash
	var file *os.File
	var cleanup func() error
	if snapshot {
		dir, mkErr := os.MkdirTemp("", "sshx-android-*")
		if mkErr != nil {
			return nil, mkErr
		}
		cleanup = func() error { return os.RemoveAll(dir) }
		name := filepath.Join(dir, filepath.Base(path))
		file, err = os.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600) // #nosec G304 -- new private directory, basename only.
		if err != nil {
			return cleanup, err
		}
		cmd.Args[0] = name
		dst = io.MultiWriter(hash, file)
	}
	n, err := io.Copy(dst, androidFileReader{ctx, src})
	if file != nil {
		if closeErr := file.Close(); err == nil {
			err = closeErr
		}
	}
	if err != nil {
		return cleanup, err
	}
	plan.Inputs["local_source"] = path
	plan.Inputs["payload_bytes"] = strconv.FormatInt(n, 10)
	plan.Inputs["payload_sha256"] = "sha256:" + hex.EncodeToString(hash.Sum(nil))
	return cleanup, nil
}

type androidFileReader struct {
	ctx    context.Context
	source io.Reader
}

func (r androidFileReader) Read(b []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.source.Read(b)
}
