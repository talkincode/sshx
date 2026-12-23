package app

import (
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/talkincode/sshx/internal/android"
	"github.com/talkincode/sshx/internal/execution"
	"github.com/talkincode/sshx/internal/sshclient"
)

func isAndroidAction(action string) bool {
	switch action {
	case "doctor", "list", "add", "remove", "info", "shell", "install", "launch", "logcat", "crash", "battery", "memory", "screenshot", "push", "pull", "ui", "tap", "input", "swipe", "wait":
		return true
	}
	return false
}

var androidPackage = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)*$`)

type androidCommand struct {
	android.Operation
	Stdin, Clear bool
	Name, Serial string
	Port         int
	Timeout      time.Duration
}

func parseAndroid(args []string) (androidCommand, error) {
	c := androidCommand{Timeout: 30 * time.Second}
	c.Limit = android.DefaultLimit
	c.Lines = 100
	var words, payload []string
	opts := map[string]string{}
	for i, a := range args {
		if a == "--" {
			payload = args[i+1:]
			break
		}
		switch a {
		case "--json", "--quiet", "--no-notices", "--no-audit", "--dry-run":
			continue
		case "--stdin", "--clear":
			flag := &c.Stdin
			if a == "--clear" {
				flag = &c.Clear
			}
			if *flag {
				return c, errors.New("duplicate input option")
			}
			*flag = true
			continue
		case "--replace":
			if c.Replace {
				return c, errors.New("duplicate --replace")
			}
			c.Replace = true
			continue
		}
		if !strings.HasPrefix(a, "-") {
			words = append(words, a)
			continue
		}
		k, v, ok := strings.Cut(a, "=")
		if !ok || v == "" || opts[k] != "" {
			return c, errors.New("expected unique --option=value arguments")
		}
		opts[k] = v
	}
	delete(opts, "--audit-output")
	if err := execution.ValidatePlanHash(opts["--expect-plan"]); err != nil {
		return c, err
	}
	delete(opts, "--expect-plan")
	if len(words) == 0 || !isAndroidAction(words[0]) {
		return c, errors.New("expected an Android action, see sshx android --help")
	}
	c.Action, words = words[0], words[1:]
	take := func(k string) string { v := opts[k]; delete(opts, k); return v }
	if (c.Stdin || c.Clear) && c.Action != "input" {
		return c, errors.New("--stdin and --clear require input")
	}
	if c.Replace && c.Action != "install" {
		return c, errors.New("--replace requires install")
	}
	if c.Action != "shell" && payload != nil {
		return c, errors.New("only shell accepts -- COMMAND")
	}
	explicitTimeout := opts["--timeout"] != ""
	if c.Action != "remove" {
		if v := take("--adb-port"); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 || n > 65535 {
				return c, errors.New("invalid ADB server port")
			}
			c.Port = n
		}
		if v := take("--timeout"); v != "" {
			d, err := time.ParseDuration(v)
			if err != nil || d <= 0 || d > time.Hour {
				return c, errors.New("timeout must be positive and at most 1h")
			}
			c.Timeout = d
		} else if c.Action == "install" || c.Action == "push" || c.Action == "pull" {
			c.Timeout = 2 * time.Minute
		}
	}
	if c.Action != "list" && c.Action != "doctor" {
		if c.Action != "remove" {
			c.Serial = take("--serial")
		}
		if c.Serial != "" && strings.ContainsAny(c.Serial, " \t\r\n") {
			return c, errors.New("invalid serial")
		}
		if c.Serial == "" || c.Action == "add" {
			if len(words) == 0 || !consoleName.MatchString(words[0]) {
				return c, errors.New("specify a valid device alias or --serial=SERIAL")
			}
			c.Name, words = words[0], words[1:]
		}
	}
	switch c.Action {
	case "ui", "tap", "input", "swipe", "wait":
		if c.Action == "wait" && !explicitTimeout {
			c.Timeout = 10 * time.Second
		}
		if err := parseAndroidUI(&c, words, take); err != nil {
			return c, err
		}
		words = nil
	case "add":
		if c.Serial == "" {
			return c, errors.New("add requires NAME --serial=SERIAL")
		}
	case "shell":
		if len(payload) == 0 || strings.TrimSpace(payload[0]) == "" {
			return c, errors.New("shell requires -- COMMAND")
		}
		c.Command = payload[0]
		if len(payload) > 1 {
			quoted := make([]string, len(payload))
			for i, v := range payload {
				quoted[i] = android.Quote(v)
			}
			c.Command = strings.Join(quoted, " ")
		}
		if sshclient.ValidateCommand(c.Command) != nil {
			return c, android.Fail("blocked", "command blocked by sshx safety check")
		}
	case "logcat", "crash":
		if c.Action == "logcat" {
			c.Package = take("--package")
			if v := take("--duration"); v != "" {
				d, err := time.ParseDuration(v)
				if err != nil || d <= 0 || d > time.Hour {
					return c, errors.New("invalid log duration")
				}
				c.Duration = d
				if !explicitTimeout && d >= c.Timeout {
					c.Timeout = d + 10*time.Second
				}
				if d >= c.Timeout {
					return c, errors.New("timeout must exceed duration")
				}
			}
		}
		if c.Duration == 0 {
			if v := take("--lines"); v != "" {
				n, err := strconv.Atoi(v)
				if err != nil || n < 1 || n > 10000 {
					return c, errors.New("--lines must be 1..10000")
				}
				c.Lines = n
			}
		}
	case "memory", "launch":
		c.Package = take("--package")
		if c.Package == "" && len(words) > 0 {
			c.Package, words = words[0], words[1:]
		}
		if c.Package == "" {
			return c, errors.New("package name required")
		}
	case "screenshot":
		v := take("--output")
		if v == "" {
			return c, errors.New("screenshot requires --output=FILE")
		}
		c.Args = []string{v}
	case "install":
		if len(words) != 1 || !strings.HasSuffix(strings.ToLower(words[0]), ".apk") {
			return c, errors.New("install requires one APK file")
		}
		c.Args, words = words, nil
	case "push", "pull":
		if len(words) != 2 {
			return c, errors.New("expected source and destination files")
		}
		remote := words[1]
		if c.Action == "pull" {
			remote = words[0]
		}
		if !strings.HasPrefix(remote, "/") || strings.ContainsAny(remote, "\r\n") || strings.HasSuffix(remote, "/") {
			return c, errors.New("use an absolute device file path")
		}
		c.Args, words = words, nil
	}
	if c.Package != "" && !androidPackage.MatchString(c.Package) {
		return c, errors.New("invalid package name")
	}
	if c.Action == "shell" || c.Action == "logcat" || c.Action == "crash" || c.Action == "memory" {
		if v := take("--max-bytes"); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 || n > 16<<20 {
				return c, errors.New("--max-bytes must be 1..16777216")
			}
			c.Limit = n
		}
	}
	if len(words) > 0 || len(opts) > 0 {
		return c, errors.New("unsupported or conflicting arguments, see sshx android --help")
	}
	return c, nil
}

func androidEffects(action string) (execution.Risk, execution.Effects) {
	var e execution.Effects
	switch action {
	case "add", "remove", "screenshot", "pull":
		e.LocalWrite = true
		if action == "remove" {
			e.Destructive = true
			return execution.RiskDestructive, e
		}
		return execution.RiskMutation, e
	case "install", "launch", "push", "shell", "input", "tap", "swipe":
		e.RemoteWrite = true
		e.Unknown = action == "shell"
	}
	return e.Risk(), e
}

type androidAlias struct {
	android.Profile
	Status string `json:"status"`
}
type androidReply struct {
	deviceReply
	Port        int               `json:"adb_port,omitempty"`
	ADB         string            `json:"adb_path,omitempty"`
	Version     string            `json:"adb_version,omitempty"`
	Ports       []int             `json:"listening_ports,omitempty"`
	Hint        string            `json:"hint,omitempty"`
	Profile     *android.Profile  `json:"profile,omitempty"`
	Device      *android.Device   `json:"device,omitempty"`
	Devices     *[]android.Device `json:"devices,omitempty"`
	Aliases     []androidAlias    `json:"aliases,omitempty"`
	Package     string            `json:"package,omitempty"`
	Replace     bool              `json:"replace,omitempty"`
	Source      string            `json:"source,omitempty"`
	Destination string            `json:"destination,omitempty"`
	Lines       int               `json:"lines,omitempty"`
	Window      string            `json:"window,omitempty"`
	MaxBytes    int               `json:"max_bytes,omitempty"`
	Timeout     string            `json:"timeout,omitempty"`
	DurationMS  int64             `json:"duration_ms"`
	android.Result
}

func executeAndroid(c *sshclient.Config, cmd androidCommand, r *androidReply) (resultErr error) {
	r.Phase = execution.PhaseResolve
	s, err := LoadSettings()
	if err != nil {
		return err
	}
	p := android.Profile{Name: cmd.Name, Serial: cmd.Serial, Port: cmd.Port}
	idx := slices.IndexFunc(s.Android, func(a android.Profile) bool { return a.Name == p.Name })
	if cmd.Action == "add" {
		if idx >= 0 {
			return errors.New("device alias already exists")
		}
	} else if cmd.Name != "" {
		if idx < 0 {
			return errors.New("unknown Android alias")
		}
		p = s.Android[idx]
		if cmd.Port != 0 && cmd.Port != p.Port {
			return errors.New("ADB port conflicts with saved device")
		}
	}
	if p.Port == 0 {
		p.Port = android.DefaultPort
	}
	if p.Port < 1 || p.Port > 65535 {
		return errors.New("invalid ADB port")
	}
	r.Port = p.Port
	if p.Serial != "" {
		r.Profile = &p
	}
	r.Timeout = cmd.Timeout.String()
	r.Package, r.Replace = cmd.Package, cmd.Replace
	switch cmd.Action {
	case "push", "pull":
		r.Source, r.Destination = cmd.Args[0], cmd.Args[1]
	case "install":
		r.Source = cmd.Args[0]
	case "screenshot":
		r.Destination = cmd.Args[0]
	case "logcat", "crash":
		if cmd.Duration > 0 {
			r.Window = cmd.Duration.String()
		} else {
			r.Lines = cmd.Lines
		}
		r.MaxBytes = cmd.Limit
	case "memory", "shell":
		r.MaxBytes = cmd.Limit
	}
	list := cmd.Action == "list" || cmd.Action == "doctor"
	if !list && cmd.Action != "remove" && p.Serial == "" {
		return errors.New("missing device serial")
	}
	opCtx, cancel := execution.WithScopedTimeout(c.Context, cmd.Timeout, "operation")
	defer cancel()
	defer r.ObserveContext(opCtx)
	cleanup, err := r.admitAndroid(opCtx, c, p, &cmd)
	if cleanup != nil {
		defer func() {
			if cleanupErr := cleanup(); cleanupErr != nil {
				resultErr = errors.Join(resultErr, android.Fail("local_io", "could not remove Android input snapshot"))
			}
		}()
	}
	if err != nil {
		return err
	}
	if cmd.Action == "remove" {
		if r.DryRun {
			return nil
		}
		s.Android = slices.Delete(s.Android, idx, idx+1)
		r.dispatch(execution.PhasePersist)
		return SaveSettings(s)
	}
	var devices []android.Device
	if !r.DryRun {
		client, locateErr := android.Locate()
		if locateErr != nil {
			return locateErr
		}
		client.Port = p.Port
		r.ADB = client.Path
		if list {
			r.dispatch(execution.PhaseExecute)
		}
		if cmd.Action == "doctor" {
			r.Ports = android.ListeningPorts(opCtx)
			r.Version, err = client.Version(opCtx)
			if err != nil {
				return err
			}
		}
		devices, err = client.Devices(opCtx)
		if err != nil {
			return err
		}
		if !list {
			d, resolveErr := p.Resolve(devices)
			if d.Serial != "" {
				r.Device = &d
			}
			if resolveErr != nil {
				return resolveErr
			}
			if cmd.Action == "add" {
				p.Model, p.Product = d.Model, d.Product
				s.Android = append(s.Android, p)
				r.dispatch(execution.PhasePersist)
				return SaveSettings(s)
			}
			client.Serial = d.Serial
			err = client.Execute(opCtx, cmd.Operation, &r.Result)
			if r.Dispatched {
				r.dispatch(execution.PhaseExecute)
			}
			return err
		}
		r.Devices = &devices
		if cmd.Action == "doctor" && len(devices) == 0 {
			r.Hint = "No devices on this server. Check USB debugging and authorization."
			for _, port := range r.Ports {
				if port != p.Port {
					r.Hint += fmt.Sprintf(" Also check --adb-port=%d.", port)
				}
			}
		}
	}
	if list {
		for _, a := range s.Android {
			status := "unchecked"
			if a.Port != p.Port {
				status = "other_server"
			} else if !r.DryRun {
				status = "device"
				if _, resolveErr := a.Resolve(devices); resolveErr != nil {
					status = androidKind(resolveErr)
				}
			}
			r.Aliases = append(r.Aliases, androidAlias{Profile: a, Status: status})
		}
	}
	return nil
}

func androidKind(err error) string {
	var failure *android.Failure
	var boundary *execution.BoundaryError
	switch {
	case errors.As(err, &boundary):
		return boundary.Kind
	case errors.As(err, &failure):
		return failure.Kind
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.As(err, new(*os.PathError)):
		return "local_io"
	default:
		return "config"
	}
}

func handleAndroid(c *sshclient.Config, audit *auditRecorder, args []string) error {
	start := time.Now()
	r := androidReply{deviceReply: newDeviceReply(c, "sshx.android.v1", c.AndroidAction)}
	cmd, err := parseAndroid(args)
	if err == nil {
		err = executeAndroid(c, cmd, &r)
	}
	r.DurationMS = time.Since(start).Milliseconds()
	if audit != nil {
		audit.event.AndroidName = cmd.Name
		audit.event.AndroidPort = r.Port
	}
	if err != nil {
		r.ErrorKind = androidKind(err)
		if cmd.UI != nil {
			switch r.ErrorKind {
			case "wrong_package", "no_window", "no_match", "ambiguous", "disabled", "protected_field", "not_editable", "not_clickable", "out_of_bounds", "incomplete":
				r.Completion = execution.CompletionNotStarted
			}
		}
	}
	if cmd.Action == "wait" {
		r.observeCondition("android_ui_state", err == nil && r.UI != nil, false)
	}
	if r.Path != "" {
		r.ChangeState = "changed"
	}
	r.finish(c, audit, err)
	if c.JSONOutput || c.DryRun {
		if encodeErr := encodeJSON(r); encodeErr != nil {
			return encodeErr
		}
		if err != nil {
			return ErrReported
		}
		return nil
	}
	if r.Stderr != "" {
		fmt.Fprint(os.Stderr, r.Stderr)
	}
	if r.Stdout != "" {
		fmt.Print(r.Stdout)
	}
	if r.Devices != nil {
		if r.Version != "" {
			fmt.Println(r.Version)
			fmt.Printf("Selected local adb port %d\n", r.Port)
			if len(r.Ports) > 0 {
				fmt.Println("Local adb listeners", r.Ports)
			}
		}
		for _, d := range *r.Devices {
			fmt.Printf("%s\t%s\t%s\n", d.Serial, d.State, d.Model)
		}
		for _, a := range r.Aliases {
			fmt.Printf("%s -> %s (port %d, %s)\n", a.Name, a.Serial, a.Port, a.Status)
		}
		if r.Hint != "" {
			fmt.Println(r.Hint)
		}
	} else if r.UI != nil {
		if cmd.Action == "ui" {
			return printAndroidTree(os.Stdout, r.UI.Nodes)
		}
		return encodeJSON(r.UI)
	} else if r.Info != nil {
		return encodeJSON(r.Info)
	} else if r.Path != "" {
		fmt.Println(r.Path)
	} else if err == nil && (cmd.Action == "add" || cmd.Action == "remove") {
		fmt.Println(cmd.Action, cmd.Name)
	}
	return err
}
