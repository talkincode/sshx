package app

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/talkincode/sshx/internal/console"
	"github.com/talkincode/sshx/internal/execution"
	"github.com/talkincode/sshx/internal/sshclient"
	"golang.org/x/term"
)

var consoleName = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$")

func isConsoleAction(s string) bool {
	switch s {
	case "list", "add", "remove", "capture", "expect", "request", "open":
		return true
	}
	return false
}

type consoleCommand struct {
	console.Operation
	On      string
	Name    string
	Path    string
	Format  string
	Baud    int
	Framing string
}

func parseConsole(args []string, jsonOutput bool) (consoleCommand, error) {
	var cmd consoleCommand
	var words []string
	opts := map[string]string{}
	for _, arg := range args {
		switch arg {
		case "--quiet", "--no-notices", "--json", "--no-audit", "--dry-run":
			continue
		}
		if !strings.HasPrefix(arg, "-") {
			words = append(words, arg)
			continue
		}
		k, v, ok := strings.Cut(arg, "=")
		if !ok || v == "" || opts[k] != "" {
			return cmd, errors.New("expected unique --option=value arguments")
		}
		opts[k] = v
	}
	delete(opts, "--audit-output")
	if err := execution.ValidatePlanHash(opts["--expect-plan"]); err != nil {
		return cmd, err
	}
	delete(opts, "--expect-plan")
	if len(words) == 0 || !isConsoleAction(words[0]) || len(words) > 2 {
		return cmd, errors.New("expected console ACTION [NAME], see sshx console --help")
	}
	cmd.Action = words[0]
	if len(words) == 2 {
		cmd.Name = words[1]
		if !consoleName.MatchString(cmd.Name) {
			return cmd, errors.New("invalid console name")
		}
	}
	take := func(k string) string { v := opts[k]; delete(opts, k); return v }
	if cmd.Action != "remove" {
		for _, key := range []string{"--on", "-h", "--host"} {
			if cmd.On == "" {
				cmd.On = take(key)
			}
		}
	}
	if cmd.Action != "list" && cmd.Action != "remove" {
		cmd.Path = take("--serial")
		if value := take("--baud"); value != "" {
			baud, err := strconv.Atoi(value)
			if err != nil || baud <= 0 {
				return cmd, errors.New("invalid --baud")
			}
			cmd.Baud = baud
		}
		cmd.Framing = strings.ToUpper(take("--framing"))
	}
	switch cmd.Action {
	case "list":
		if cmd.Name != "" {
			return cmd, errors.New("list takes no target")
		}
	case "remove":
		if cmd.Name == "" {
			return cmd, errors.New("remove requires a name")
		}
	case "add":
		if cmd.Name == "" || cmd.Path == "" {
			return cmd, errors.New("add requires a name and --serial=PATH")
		}
	default:
		if (cmd.Name == "") == (cmd.Path == "") {
			return cmd, errors.New("specify a console name or --serial=PATH")
		}
	}
	if cmd.Action == "open" && jsonOutput {
		return cmd, errors.New("open is human-only and does not support --json")
	}
	if cmd.Action == "capture" || cmd.Action == "expect" || cmd.Action == "request" {
		key := "--timeout"
		if cmd.Action == "capture" {
			key = "--duration"
		}
		timeout, err := time.ParseDuration(firstNonEmpty(take(key), "10s"))
		if err != nil || timeout <= 0 || timeout > 24*time.Hour {
			return cmd, errors.New("duration must be positive and at most 24h")
		}
		cmd.Timeout = timeout
		limit, err := strconv.Atoi(firstNonEmpty(take("--max-bytes"), "1048576"))
		if err != nil || limit < 1 || limit > 16<<20 {
			return cmd, errors.New("--max-bytes must be 1..16777216")
		}
		cmd.Limit = limit
		cmd.Format = firstNonEmpty(take("--format"), "text")
		switch cmd.Format {
		case "text", "hex":
		case "raw":
			if jsonOutput || term.IsTerminal(1) {
				return cmd, errors.New("raw requires redirected stdout without --json")
			}
		default:
			return cmd, errors.New("unknown --format")
		}
	}
	if cmd.Action == "expect" {
		cmd.Match = []byte(take("--match"))
		if len(cmd.Match) == 0 {
			return cmd, errors.New("expect requires --match=TEXT")
		}
	}
	if cmd.Action == "request" {
		if msg := take("--send"); msg != "" {
			eol, ok := map[string]string{"": "", "none": "", "cr": "\r", "lf": "\n", "crlf": "\r\n"}[take("--eol")]
			if !ok {
				return cmd, errors.New("invalid --eol")
			}
			cmd.Send = []byte(msg + eol)
		} else {
			data, err := hex.DecodeString(take("--send-hex"))
			if err != nil || len(data) == 0 {
				return cmd, errors.New("request requires --send=TEXT or --send-hex=HEX")
			}
			cmd.Send = data
		}
		if len(cmd.Send) > 65536 {
			return cmd, errors.New("request exceeds 64 KiB")
		}
		if until := take("--until"); until != "" {
			cmd.Match = []byte(until)
		} else if prefix := take("--length-prefix"); prefix != "" {
			widths := map[string]int{"u16le": 2, "u16be": 2, "u32le": 4, "u32be": 4}
			if widths[prefix] == 0 || widths[prefix] > cmd.Limit {
				return cmd, errors.New("invalid --length-prefix or insufficient receive limit")
			}
			cmd.LengthPrefix = prefix
		} else {
			size, err := strconv.Atoi(take("--read-bytes"))
			if err != nil || size <= 0 || size > cmd.Limit {
				return cmd, errors.New("specify --until=TEXT, --length-prefix or --read-bytes=N within receive limit")
			}
			cmd.Exact = size
		}
	}
	if len(cmd.Match) > cmd.Limit {
		return cmd, errors.New("match exceeds receive limit")
	}
	if len(opts) > 0 {
		return cmd, errors.New("unsupported or conflicting console options, see sshx console --help")
	}
	return cmd, nil
}

type consoleAlias struct {
	console.Profile
	ResolvedPath string `json:"resolved_path,omitempty"`
	Status       string `json:"status"`
}

type consoleReply struct {
	deviceReply
	Transport  string           `json:"transport,omitempty"`
	SSHHost    string           `json:"ssh_host,omitempty"`
	Via        string           `json:"via,omitempty"`
	Profile    *console.Profile `json:"profile,omitempty"`
	Ports      *[]console.Port  `json:"ports,omitempty"`
	Aliases    []consoleAlias   `json:"aliases,omitempty"`
	Format     string           `json:"format,omitempty"`
	Output     string           `json:"data,omitempty"`
	Timeout    string           `json:"timeout,omitempty"`
	PlannedTX  int              `json:"planned_bytes,omitempty"`
	MaxBytes   int              `json:"max_bytes,omitempty"`
	Prefix     string           `json:"length_prefix,omitempty"`
	Exact      int              `json:"read_bytes,omitempty"`
	WriteState string           `json:"write_state,omitempty"`
	console.Result
}

func runSSHConsole(c *sshclient.Config, audit *auditRecorder, s *Settings, p *console.Profile, op console.Operation, r *consoleReply) ([]console.Port, error) {
	r.Transport, r.SSHHost = "ssh", p.On
	if op.Action == "request" || op.Action == "open" {
		r.Risk, r.Effects = execution.RiskMutation, execution.Effects{RemoteWrite: true}
	}
	if audit != nil {
		audit.event.HostInput = p.On
	}
	host, err := GetHost(s, p.On)
	if err != nil {
		return nil, err
	}
	*c = *buildInventoryConfig(host, s, c)
	if c.DialTimeout <= 0 {
		c.DialTimeout = 10 * time.Second
	}
	if err = materializeJumpChain(c, s); err != nil {
		return nil, err
	}
	r.Via = c.Via
	if err = r.admitConsole(c, *p, op); err != nil || r.DryRun {
		return nil, err
	}
	r.Phase = execution.PhaseConnect
	inheritJumpPassword(c)
	client, err := sshclient.NewSSHClient(c)
	if err != nil {
		return nil, err
	}
	defer func() {
		_ = client.Close() //nolint:errcheck // the serial channel is already finished
		audit.recordPeer(client)
		audit.recordHops(client)
	}()
	if err = client.Connect(); err != nil {
		return nil, err
	}
	if op.Action == "list" {
		r.dispatch(execution.PhaseExecute)
	}
	return client.SerialConsole(p, op, &r.Result)
}

func executeConsole(c *sshclient.Config, audit *auditRecorder, cmd consoleCommand, r *consoleReply) error {
	r.Phase = execution.PhaseResolve
	s, err := LoadSettings()
	if err != nil {
		return err
	}
	idx := slices.IndexFunc(s.Consoles, func(p console.Profile) bool { return p.Name == cmd.Name })
	p := console.Profile{On: cmd.On, Name: cmd.Name, Port: console.Port{Path: cmd.Path}, Baud: 115200, Framing: "8N1"}
	if cmd.Action != "list" {
		r.Profile = &p
	}
	if cmd.Action == "add" {
		if idx >= 0 {
			return errors.New("console name already exists")
		}
	} else if cmd.Name != "" {
		if idx < 0 {
			return errors.New("unknown console name")
		}
		p = s.Consoles[idx]
		if cmd.On != "" && cmd.On != p.On {
			return errors.New("host conflicts with saved console binding")
		}
	}
	if cmd.Action == "remove" {
		if err = r.admitConsole(c, p, cmd.Operation); err != nil || r.DryRun {
			return err
		}
		s.Consoles = slices.Delete(s.Consoles, idx, idx+1)
		r.dispatch(execution.PhasePersist)
		return SaveSettings(s)
	}
	if cmd.Baud != 0 {
		p.Baud = cmd.Baud
	}
	if cmd.Framing != "" {
		p.Framing = cmd.Framing
	}
	if err = p.Validate(); err != nil {
		return err
	}
	if cmd.Timeout > 0 {
		r.Timeout = cmd.Timeout.String()
	}
	r.PlannedTX = len(cmd.Send)
	r.Prefix, r.Exact, r.MaxBytes = cmd.LengthPrefix, cmd.Exact, cmd.Limit
	r.Format = cmd.Format
	var ports []console.Port
	if p.On != "" {
		ports, err = runSSHConsole(c, audit, s, &p, cmd.Operation, r)
	} else if err = r.admitConsole(c, p, cmd.Operation); err == nil && !r.DryRun {
		if cmd.Action == "list" {
			r.dispatch(execution.PhaseExecute)
		}
		ports, err = console.Discover(c.Context)
		if err == nil && cmd.Action != "list" {
			_, err = p.Select(ports, cmd.Action)
			if err == nil && cmd.Action != "add" {
				err = console.Run(c.Context, p, cmd.Operation, &r.Result)
			}
		}
	}
	if cmd.Action == "list" {
		if err != nil {
			return err
		}
		if !r.DryRun {
			r.Ports = &ports
		}
		for _, saved := range s.Consoles {
			if saved.On != p.On {
				continue
			}
			alias := consoleAlias{Profile: saved, Status: "unchecked"}
			if !r.DryRun {
				current, resolveErr := saved.Port.Resolve(ports)
				alias.Status = "present"
				if resolveErr != nil {
					alias.Status = consoleError(resolveErr, r)
				}
				alias.ResolvedPath = current.Path
			}
			r.Aliases = append(r.Aliases, alias)
		}
		return nil
	}
	if cmd.Action == "add" && err == nil && !r.DryRun {
		s.Consoles = append(s.Consoles, p)
		r.dispatch(execution.PhasePersist)
		return SaveSettings(s)
	}
	if r.Format == "text" && !utf8.Valid(r.Data) {
		r.Format = "hex"
	}
	switch r.Format {
	case "hex":
		r.Output = hex.EncodeToString(r.Data)
	case "text":
		r.Output = string(r.Data)
	}
	return err
}

func consoleError(err error, r *consoleReply) string {
	var boundary *execution.BoundaryError
	switch {
	case errors.As(err, &boundary):
		return boundary.Kind
	case errors.Is(err, console.ErrBridge), errors.Is(err, console.ErrProtocol):
		return "protocol"
	case errors.Is(err, console.ErrUnsupported):
		return "unsupported"
	case errors.Is(err, console.ErrRemoteIO):
		return "remote_io"
	case errors.Is(err, console.ErrBusy):
		return "busy"
	case errors.Is(err, console.ErrMissing), errors.Is(err, os.ErrNotExist):
		return "not_found"
	case errors.Is(err, console.ErrAmbiguous):
		return "ambiguous"
	case errors.Is(err, console.ErrLimit):
		return "limit"
	case errors.Is(err, console.ErrDisconnected):
		return "disconnected"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, os.ErrPermission):
		return "permission"
	case r.Transport == "ssh" && classifyError(err) != "error":
		return classifyError(err)
	case r.Opened || errors.As(err, new(*os.PathError)):
		return "local_io"
	default:
		return "config"
	}
}

// Bytes or a positive open acknowledge the corresponding exchange. Losing
// the write acknowledgement still leaves execution unknown.
func (r *consoleReply) observeExchange(hasMatch bool, err error) {
	if r.Opened || r.WriteUncertain {
		r.dispatch(execution.PhaseExecute)
		if !r.WriteUncertain && (r.Sent > 0 || r.Received > 0 || r.Action != "request") {
			yes := true
			r.Executed = &yes
			if err != nil && (r.Sent > 0 || r.Received > 0) {
				r.Completion = execution.CompletionPartial
			}
		}
	}
	if hasMatch {
		r.observeCondition("serial_match", r.Matched, r.Action == "request")
	}
}

func handleConsole(c *sshclient.Config, audit *auditRecorder, args []string) error {
	r := consoleReply{deviceReply: newDeviceReply(c, "sshx.console.v1", c.ConsoleAction)}
	cmd, err := parseConsole(args, c.JSONOutput)
	if err == nil {
		err = executeConsole(c, audit, cmd, &r)
	}
	if cmd.Action == "request" && r.PlannedTX > 0 {
		switch {
		case r.WriteUncertain:
			r.WriteState = "unknown"
			err = fmt.Errorf("remote serial write unconfirmed, verify device state before retrying: %w", err)
		case r.Sent == 0:
			r.WriteState = "not_sent"
		case r.Sent < r.PlannedTX:
			r.WriteState = "partial"
		default:
			r.WriteState = "sent"
		}
	}
	if audit != nil {
		audit.event.ConsoleWriteState = r.WriteState
		audit.event.ConsoleTX = r.Sent
		audit.event.ConsoleRX = r.Received
		if r.Profile != nil {
			audit.event.ConsoleName = r.Profile.Name
			audit.event.ConsolePort = r.Profile.Port.Path
		}
	}
	if err != nil {
		r.ErrorKind = consoleError(err, &r)
	}
	r.observeExchange(len(cmd.Match) > 0, err)
	r.finish(c, audit, err)
	if c.JSONOutput || c.DryRun {
		if outputErr := encodeJSON(r); outputErr != nil {
			return outputErr
		}
		if err != nil {
			return ErrReported
		}
		return nil
	}
	if r.Ports != nil {
		for _, p := range *r.Ports {
			fmt.Printf("%s\t%s:%s\t%q\t%q\n", p.Path, p.VID, p.PID, p.Product, p.Serial)
		}
		for _, p := range r.Aliases {
			label := firstNonEmpty(p.ResolvedPath, p.Status)
			fmt.Printf("%s -> %s (%d %s)\n", p.Name, label, p.Baud, p.Framing)
		}
	} else if r.Format == "raw" {
		_, outErr := os.Stdout.Write(r.Data)
		return errors.Join(err, outErr)
	} else if r.Output != "" {
		if _, outErr := fmt.Fprint(os.Stdout, r.Output); outErr != nil {
			return outErr
		}
	} else if err == nil && (cmd.Action == "add" || cmd.Action == "remove") {
		fmt.Printf("%s %s (%s)\n", cmd.Action, cmd.Name, r.Profile.Port.Path)
	}
	return err
}
