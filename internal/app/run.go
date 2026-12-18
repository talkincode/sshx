package app

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/talkincode/sshx/internal/execution"
	"github.com/talkincode/sshx/internal/keyringstore"
	"github.com/talkincode/sshx/internal/sshclient"
)

// keyringSecrets adapts the OS keyring to typed credential roles.
type keyringSecrets struct{}

func (keyringSecrets) GetSSHPassword(key string) (string, error) {
	return sshclient.GetSSHPassword(key)
}

func (keyringSecrets) GetSudoPassword(key string) (string, error) {
	return sshclient.GetSudoPassword(key)
}

// HandleRun executes the versioned sshx run contract.
func HandleRun(config *sshclient.Config, audit *auditRecorder) error {
	req, payload, buildErr := buildRunRequest(config)
	if buildErr != nil {
		return reportRunRequestFailure(config, audit, buildErr)
	}

	hosts, defaults, loadErr := loadHostRecords(config)
	if loadErr != nil {
		return reportRunRequestFailure(config, audit, loadErr)
	}
	snap, resolveErr := execution.ResolveTargets(hosts, req.Targets, defaults)
	if resolveErr == nil {
		var viaOverride *string
		if config.ViaSet {
			via := config.Via
			viaOverride = &via
		}
		for i := range snap.Targets {
			resolved, hopErr := execution.ResolveJumps(hosts, snap.Targets[i], viaOverride)
			if hopErr != nil {
				resolveErr = hopErr
				break
			}
			snap.Targets[i] = resolved
		}
	}
	if resolveErr != nil {
		if config.DryRun && config.ExpectPlan == "" {
			preview := execution.BuildDryRunPlan(req, hosts, defaults, payload)
			attachRunSecretBackend(&preview)
			return emitRunDryRun(config, preview)
		}
		return reportRunRequestFailure(config, audit, resolveErr)
	}
	if req.Limits.GlobalTimeout == 0 && req.Limits.Timeout > 0 {
		waves := time.Duration(max(1, (snap.Count+req.Limits.Concurrency-1)/req.Limits.Concurrency))
		if req.Limits.Timeout > (time.Duration(1<<63-1)-5*time.Second)/waves {
			return reportRunRequestFailure(config, audit, fmt.Errorf("%w: derived global timeout is too large", execution.ErrConfig))
		}
		req.Limits.GlobalTimeout = req.Limits.Timeout*waves + 5*time.Second
	}
	plan, planErr := prepareRunPlan(config, req, &snap, payload)
	if planErr != nil {
		return reportRunRequestFailure(config, audit, planErr, plan)
	}

	if config.DryRun {
		preview := execution.BuildDryRunPlan(req, hosts, defaults, payload)
		preview.Plan = plan
		preview.PlanHash, preview.Risk, preview.Effects = plan.PlanHash, plan.Risk, plan.Effects
		attachRunSecretBackend(&preview)
		return emitRunDryRun(config, preview)
	}

	if normErr := execution.NormalizeRequest(req); normErr != nil {
		return reportRunRequestFailure(config, audit, normErr, plan)
	}
	if safetyErr := execution.SafetyCheck(req, payloadBytes(payload)); safetyErr != nil {
		return reportRunRequestFailure(config, audit, safetyErr, plan)
	}

	ctx := config.Context
	if ctx == nil {
		ctx = context.Background()
	}
	if req.Limits.GlobalTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = execution.WithScopedTimeout(ctx, req.Limits.GlobalTimeout, "global")
		defer cancel()
	}

	var events execution.EventWriter
	switch {
	case req.JSONLOutput:
		events = &execution.JSONLWriter{W: os.Stdout}
	case req.JSONOutput && snap.Count == 1:
		events = executionNoopEvents{}
	case req.JSONOutput && snap.Count > 1:
		// Multi-target JSON mode defaults to JSONL stream.
		events = &execution.JSONLWriter{W: os.Stdout}
		req.JSONLOutput = true
	default:
		events = &execution.HumanWriter{W: os.Stdout}
	}

	outcome, execErr := execution.Execute(ctx, execution.RunOptions{
		Request:  req,
		Snapshot: snap,
		Payload:  payload,
		Secrets:  keyringSecrets{},
		Events:   events,
	})
	if execErr != nil {
		if outcome.RunID != "" {
			recordRunAudit(audit, config, req, snap, outcome)
			reportRunSudoPromptFailures(config, outcome, req.Action.Command)
			return execErr
		}
		return reportRunRequestFailure(config, audit, execErr)
	}

	persistenceStatus := recordRunAudit(audit, config, req, snap, outcome)
	reportRunSudoPromptFailures(config, outcome, req.Action.Command)

	// Single-target --json emits one versioned result document.
	if req.JSONOutput && !req.JSONLOutput && outcome.Single != nil {
		result := struct {
			*execution.Result
			AuditStatus string `json:"audit_status"`
		}{outcome.Single, persistenceStatus}
		if err := encodeJSON(result); err != nil {
			return fmt.Errorf("%w: deliver run result: %w", execution.ErrLocalIO, err)
		}
	}

	code := execution.ProcessExitCode(outcome.Counts, nil)
	switch code {
	case 0:
		return nil
	case 255:
		return fmt.Errorf("run failed")
	default:
		return &ExitError{Code: code}
	}
}

// reportRunSudoPromptFailures explains a per-target sudo refusal that sshx
// cannot auto-fill: the stored password only rewrites a leading sudo, so a
// mid-command sudo stops with "a password is required". Hints go to the human
// notice stream independently of the configured log level.
func reportRunSudoPromptFailures(config *sshclient.Config, outcome execution.RunOutcome, command string) {
	hint, needed := sshclient.NonLeadingSudoHint(command)
	if !needed {
		return
	}
	out := noticeWriter(config)
	for _, res := range outcome.Results {
		if !sshclient.SudoPasswordPromptFailure(res.Stderr + res.Stdout) {
			continue
		}
		if label := res.Target.Alias; label != "" {
			writeDiagnosticNote(out, "sshx: [%s] %s\n", label, hint)
			continue
		}
		writeDiagnosticNote(out, "sshx: %s\n", hint)
	}
}

type executionNoopEvents struct{}

func (executionNoopEvents) WriteEvent(execution.Event) error { return nil }

func emitRunDryRun(config *sshclient.Config, plan execution.DryRunPlan) error {
	if config.JSONOutput || config.JSONLOutput {
		return encodeJSON(plan)
	}
	fmt.Println("=== sshx run dry-run ===")
	fmt.Printf("Valid: %t\n", plan.Valid)
	fmt.Printf("Action: %s intent=%s\n", plan.Action.Kind, plan.Action.Intent)
	if plan.Action.PayloadSHA256 != "" {
		fmt.Printf("Payload: sha256=%s bytes=%d\n", plan.Action.PayloadSHA256, plan.Action.PayloadBytes)
	}
	if plan.Action.Command != "" {
		fmt.Printf("Command: %s\n", plan.Action.Command)
	}
	fmt.Printf("Targets: %d digest=%s\n", plan.Snapshot.Count, plan.Snapshot.SelectorDigest)
	for _, t := range plan.Snapshot.Targets {
		alias := t.Alias
		if alias == "" {
			alias = "(literal)"
		}
		fmt.Printf("  - [%d] %s %s@%s:%s sudo_key=%s ssh_pw_key=%s\n",
			t.Index, alias, t.User, t.Address, t.Port, t.SudoPasswordKey, t.SSHPasswordKey)
	}
	for _, s := range plan.Snapshot.Skipped {
		fmt.Printf("  skip %s: %s\n", s.Alias, s.Reason)
	}
	fmt.Printf("Concurrency: %d failure_mode=%s\n", plan.Limits.Concurrency, plan.Policy.FailureMode)
	if plan.SecretBackend != "" {
		fmt.Printf("Secret backend: %s", plan.SecretBackend)
		if plan.SecretUnlock != "" {
			fmt.Printf(" unlock=%s", plan.SecretUnlock)
		}
		fmt.Println()
	}
	fmt.Printf("Would connect/execute/read_secret/mutate_remote: %t/%t/%t/%t\n",
		plan.WouldConnect, plan.WouldExecute, plan.WouldReadSecret, plan.WouldMutateRemote)
	if plan.Error != nil {
		fmt.Printf("Error: kind=%s message=%s\n", plan.Error.Kind, plan.Error.Message)
	}
	return nil
}

func attachRunSecretBackend(plan *execution.DryRunPlan) {
	status := keyringstore.Inspect()
	plan.SecretBackend = status.Backend
	if status.Unlock != keyringstore.UnlockNone {
		plan.SecretUnlock = status.Unlock
	}
	if _, err := keyringstore.Backend(); err != nil && plan.Valid {
		plan.Valid = false
		plan.WouldConnect = false
		plan.WouldExecute = false
		plan.WouldReadSecret = false
		plan.WouldMutateRemote = false
		plan.Error = execution.BuildError(err, execution.ErrorKindConfig, plan.Action.Intent, execution.CompletionNotStarted)
	}
}

func reportRunRequestFailure(config *sshclient.Config, audit *auditRecorder, err error, plans ...*execution.Plan) error {
	kind := execution.Classify(err)
	if kind == "" {
		kind = execution.ErrorKindConfig
	}
	if audit != nil {
		audit.recordFailure(config, sshclient.AuthMethodUnknown, kind, err)
	}
	var plan *execution.Plan
	if len(plans) > 0 {
		plan = plans[0]
	}
	meta := execution.NewMetadata(plan, config.ExecutionID)
	attachPrepared(config, &preparedOperation{plan: plan, meta: meta, audit: audit})
	phase := execution.PhaseResolve
	if kind == execution.ErrorKindBlocked {
		phase = execution.PhaseAdmission
	}
	res := execution.Result{
		Metadata:      meta,
		SchemaVersion: execution.ResultSchemaVersion,
		RunID:         config.ExecutionID,
		Status:        execution.StatusFailed,
		Phase:         phase,
		Completion:    execution.CompletionNotStarted,
		ExitCode:      -1,
		Success:       false,
		Error:         execution.BuildError(err, kind, execution.IntentUnknown, execution.CompletionNotStarted),
		ErrorKind:     kind,
	}
	if res.Error != nil {
		res.Error.Message = redactAuditText(config, res.Error.Message)
	}
	if config.JSONOutput || config.JSONLOutput {
		if encErr := emitLifecycleJSON(config, res); encErr != nil {
			return encErr
		}
		return ErrReported
	}
	if _, finalizeErr := finalizeLifecycle(config, res); finalizeErr != nil {
		return finalizeErr
	}
	return err
}

func encodeJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)
	return enc.Encode(v)
}

func payloadBytes(p *execution.Payload) []byte {
	if p == nil {
		return nil
	}
	return p.Bytes
}

func loadHostRecords(config *sshclient.Config) ([]execution.HostRecord, execution.HostRecord, error) {
	settings, err := LoadSettings()
	if err != nil {
		return nil, execution.HostRecord{}, fmt.Errorf("%w: load settings: %v", execution.ErrConfig, err)
	}
	hosts := make([]execution.HostRecord, 0, len(settings.Hosts))
	for _, h := range settings.Hosts {
		hosts = append(hosts, hostToRecord(h))
	}
	defaults := execution.HostRecord{
		Port:            firstNonEmptyStr(config.Port, sshclient.DefaultSSHPort),
		User:            firstNonEmptyStr(config.User, sshclient.DefaultSSHUser),
		KeyPath:         firstNonEmptyStr(config.KeyPath, settings.Key),
		SSHPasswordKey:  config.SSHPasswordKey,
		SudoPasswordKey: config.SudoKey,
		Bind:            config.Bind,
		BindSet:         config.BindSet,
		Via:             config.Via,
	}
	if config.ViaSet {
		defaults.Via = config.Via
	}
	return hosts, defaults, nil
}

func hostToRecord(h HostConfig) execution.HostRecord {
	return execution.HostRecord{
		Name:            h.Name,
		Address:         h.Host,
		Port:            h.Port,
		User:            h.User,
		KeyPath:         h.Key,
		SSHPasswordKey:  h.EffectiveSSHPasswordKey(),
		SudoPasswordKey: h.EffectiveSudoPasswordKey(),
		Groups:          append([]string(nil), h.Groups...),
		Tags:            cloneTags(h.Tags),
		Bind:            h.Bind,
		Via:             h.Via,
	}
}

func cloneTags(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func firstNonEmptyStr(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func buildRunRequest(config *sshclient.Config) (*execution.Request, *execution.Payload, error) {
	req := &execution.Request{
		SchemaVersion: execution.RequestSchemaVersion,
		RequestID:     config.RequestID,
		Targets: execution.TargetSelector{
			Names:    append([]string(nil), config.RunTargets...),
			Groups:   append([]string(nil), config.RunGroups...),
			Tags:     cloneTags(config.RunTags),
			AllHosts: config.RunAllHosts,
			Address:  config.RunAddress,
			Port:     config.Port,
			User:     config.User,
		},
		Action: execution.ActionSpec{
			Kind:            config.RunActionKind,
			Intent:          config.RunIntent,
			Command:         config.Command,
			ScriptPath:      config.ScriptFile,
			ScriptArgs:      config.ScriptArgs,
			CommandStdin:    config.RunStdinFile != "",
			ScriptFromStdin: config.ScriptStdin,
			ScriptRunner:    execution.ScriptRunnerSH,
			UseSudo:         config.RunUseSudo,
		},
		Limits: execution.Limits{
			Concurrency:             config.RunConcurrency,
			Timeout:                 config.Timeout,
			MaxOutputBytesPerTarget: config.MaxOutputBytes,
			MaxPayloadBytes:         config.MaxPayloadBytes,
			HostTimeout:             config.HostTimeout,
			GlobalTimeout:           config.GlobalTimeout,
		},
		Policy: execution.Policy{
			MaxFailures:          config.MaxFailures,
			FailureMode:          config.FailureMode,
			SafetyCheckEnabled:   config.SafetyCheck,
			SafetyBypass:         config.Force || !config.SafetyCheck,
			BypassReason:         config.BypassReason,
			AcceptUnknownHost:    config.AcceptUnknownHost,
			AllowInsecureHostKey: config.AllowInsecureHostKey,
			KnownHostsPath:       config.KnownHostsPath,
			UseKeyAuth:           config.UseKeyAuth,
			KeyPath:              config.KeyPath,
			SSHPasswordKey:       config.SSHPasswordKey,
			// Run resolves each target's sudo key from its host record, so the policy
			// carries only an explicit caller choice: the built-in default must not
			// shadow a host's sudo_password_key (issue #78).
			SudoPasswordKey: sudoKeyChoice(config),
			SSHPassword:     config.Password,
			Bind:            config.Bind,
			BindSet:         config.BindSet,
		},
		JSONOutput:   config.JSONOutput,
		JSONLOutput:  config.JSONLOutput,
		DryRun:       config.DryRun,
		AuditEnabled: config.AuditEnabled,
		AuditOutput:  config.AuditOutput,
	}

	// Infer action kind when not set explicitly.
	if req.Action.Kind == "" {
		switch {
		case config.ScriptFile != "" || config.ScriptStdin:
			req.Action.Kind = execution.ActionScript
		default:
			req.Action.Kind = execution.ActionCommand
		}
	}
	if req.Action.Intent == "" {
		if req.Action.UseSudo || sshclient.CommandUsesSudo(req.Action.Command) {
			req.Action.Intent = execution.IntentChange
		} else {
			req.Action.Intent = execution.IntentRead
		}
	}
	if !req.Action.UseSudo {
		if hint, needed := sshclient.NonLeadingSudoHint(req.Action.Command); needed {
			// Non-interactive sessions cannot answer a mid-command sudo prompt and
			// auto-fill only rewrites the leading token. Say so before connecting.
			req.Action.SudoAutofillSkipped = true
			writeDiagnosticNote(noticeWriter(config), "%s\n", hint)
		}
	}
	if req.Policy.FailureMode == "" {
		req.Policy.FailureMode = execution.FailureContinue
	}
	if req.Limits.Concurrency == 0 {
		req.Limits.Concurrency = execution.DefaultConcurrency
	}

	// Compatibility: single --target from -h when using run with host alias flag mapping.
	if len(req.Targets.Names) == 0 && req.Targets.Address == "" && !req.Targets.AllHosts &&
		len(req.Targets.Groups) == 0 && len(req.Targets.Tags) == 0 && config.Host != "" {
		// In run mode -h is treated as strict alias unless --address was set.
		req.Targets.Names = []string{config.Host}
	}

	if err := execution.NormalizeRequest(req); err != nil {
		return nil, nil, err
	}

	if len(req.Action.ScriptArgs) > 0 {
		// JSON array framing preserves empty arguments and argument boundaries.
		args, err := json.Marshal(req.Action.ScriptArgs)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: encode script arguments: %v", execution.ErrConfig, err)
		}
		req.Action.ScriptArgsSHA = execution.Digest(args)
	}
	var payload *execution.Payload
	switch req.Action.Kind {
	case execution.ActionScript:
		if req.Action.ScriptFromStdin {
			p, loadErr := execution.LoadScriptStdin(os.Stdin, req.Limits.MaxPayloadBytes)
			if loadErr != nil {
				return nil, nil, loadErr
			}
			payload = &p
		} else {
			p, loadErr := execution.LoadScriptFile(req.Action.ScriptPath, req.Limits.MaxPayloadBytes)
			if loadErr != nil {
				return nil, nil, loadErr
			}
			payload = &p
		}
		req.Action.PayloadSHA256 = payload.SHA256
		req.Action.PayloadBytes = payload.Size
		// An explicit --shell wins; otherwise a shebang selects the interpreter
		// so a bash script keeps bash semantics (set -o pipefail, arrays, …)
		// instead of being silently run by sh.
		if runner := runnerFromConfig(config, payload); runner != "" {
			req.Action.ScriptRunner = runner
		}
		if !req.Action.UseSudo && sshclient.ContainsSudoCommand(string(payload.Bytes)) {
			req.Action.SudoAutofillSkipped = true
			writeDiagnosticNote(noticeWriter(config), "sshx: the script contains `sudo` but --sudo was not requested; sshx cannot inject a password for a nested sudo (its stdin carries the script). Re-run with --sudo to run the interpreter privileged, or remove the sudo calls.\n")
		}
	case execution.ActionCommand:
		stat, statErr := os.Stdin.Stat()
		redirected := statErr == nil && (stat.Mode().IsRegular() || stat.Mode()&os.ModeNamedPipe != 0)
		if req.Action.CommandStdin || redirected {
			input, err := execution.LoadCommandInput(os.Stdin, config.RunStdinFile, req.Limits.MaxPayloadBytes)
			if err != nil {
				return nil, nil, err
			}
			if req.Action.CommandStdin || input.Size > 0 {
				payload = &input
				req.Action.CommandStdin = true
				req.Action.PayloadSHA256, req.Action.PayloadBytes = input.SHA256, input.Size
			}
		}
	}

	return req, payload, nil
}

// runnerFromConfig resolves the script interpreter: an explicit --shell first,
// then the payload's shebang when it names a supported shell. An unsupported
// shebang is reported rather than silently downgraded to sh.
func runnerFromConfig(config *sshclient.Config, payload *execution.Payload) string {
	if s := strings.TrimSpace(config.ScriptShell); s != "" {
		return s
	}
	if payload != nil && payload.Shebang != "" {
		return payload.Shebang
	}
	return ""
}

func recordRunAudit(audit *auditRecorder, config *sshclient.Config, req *execution.Request, snap execution.TargetSnapshot, outcome execution.RunOutcome) string {
	if audit == nil {
		return "disabled"
	}
	audit.event.Mode = "run"
	audit.event.Action = req.Action.Kind
	audit.event.RunID = outcome.RunID
	audit.event.RequestID = req.RequestID
	audit.event.SelectorDigest = snap.SelectorDigest
	audit.event.PayloadSHA256 = req.Action.PayloadSHA256
	audit.event.ActionIntent = req.Action.Intent
	audit.event.BypassReason = req.Policy.BypassReason
	audit.event.Concurrency = req.Limits.Concurrency
	audit.event.FailureMode = req.Policy.FailureMode
	audit.event.TargetCount = snap.Count
	// Run resolves the sudo key per target, so the summary records only a caller
	// choice: the built-in default would misreport a fleet whose hosts each carry
	// their own sudo_password_key (issue #78). Per-target events record the
	// reference each host actually used.
	audit.event.SudoKey = sudoKeyChoice(config)
	audit.sudoKeyResolved = true
	audit.completed = true
	audit.event.Metadata = outcome.Metadata
	if outcome.Counts.Succeeded == outcome.Counts.Selected && outcome.Counts.Failed == 0 {
		code := 0
		audit.event.ExitCode = &code
		audit.event.Outcome = auditStatus{Status: "succeeded"}
	} else {
		code := 1
		audit.event.ExitCode = &code
		audit.event.Outcome = auditStatus{Status: "failed", ErrorKind: "aggregate", Message: fmt.Sprintf("succeeded=%d failed=%d skipped=%d uncertain=%d", outcome.Counts.Succeeded, outcome.Counts.Failed, outcome.Counts.Skipped, outcome.Counts.Uncertain)}
	}
	// Per-target audit lines are best-effort additional records. Persistence
	// status must stay independent of the execution outcome and fingerprint.
	var firstTargetErr error
	var failedTargets int
	for _, tr := range outcome.Results {
		if auditErr := writeTargetAudit(config, outcome.RunID, req, tr); auditErr != nil {
			failedTargets++
			if firstTargetErr == nil {
				firstTargetErr = auditErr
			}
		}
	}
	// An unwritable destination often affects all events. If the parent write
	// fails, RunContext issues the one warning; otherwise summarize any failed
	// target writes here. finish caches the result rather than appending twice.
	if auditErr := audit.finish(config, nil); auditErr != nil {
		return "failed"
	}
	if failedTargets != 0 {
		writeDiagnosticNote(noticeWriter(config), "sshx: warning: failed to write audit event for %d target(s): %v\n", failedTargets, firstTargetErr)
		return "failed"
	}
	return "written"
}

func writeTargetAudit(config *sshclient.Config, runID string, req *execution.Request, tr execution.TargetResult) error {
	if config == nil || !config.AuditEnabled || config.DryRun {
		return nil
	}
	// The audit event must name the credential this target used: run resolves the
	// sudo and SSH password keys from the host record, while the caller-level
	// config still carries the caller's choice or the built-in default.
	targetConfig := *config
	targetConfig.SudoKey = execution.SudoKeyForTarget(req.Policy.SudoPasswordKey, tr.Target.SudoPasswordKey)
	targetConfig.SSHPasswordKey = firstNonEmptyStr(req.Policy.SSHPasswordKey, tr.Target.SSHPasswordKey)
	rec := newAuditRecorder(&targetConfig)
	if rec == nil {
		return nil
	}
	rec.sudoKeyResolved = true
	rec.event.Mode = "run"
	rec.event.Action = req.Action.Kind
	rec.event.RunID = runID
	rec.event.RequestID = req.RequestID
	rec.event.HostInput = tr.Target.Alias
	rec.event.HostResolved = tr.Target.Address
	rec.event.Port = tr.Target.Port
	rec.event.User = tr.Target.User
	rec.event.Command = redactSensitiveText(req.Action.Command)
	rec.event.PayloadSHA256 = req.Action.PayloadSHA256
	rec.event.ActionIntent = req.Action.Intent
	rec.event.BypassReason = req.Policy.BypassReason
	rec.event.TargetIndex = &tr.Target.Index
	rec.event.Completion = tr.Completion
	rec.event.Phase = tr.Phase
	rec.event.AuthMethod = tr.AuthMethod
	rec.event.Metadata = tr.Metadata
	rec.completed = true
	code := tr.ExitCode
	rec.event.ExitCode = &code
	rec.event.DurationMs = tr.DurationMs
	if tr.Status == execution.StatusSucceeded {
		rec.event.Outcome = auditStatus{Status: "succeeded"}
	} else if tr.Error != nil {
		rec.event.Outcome = auditStatus{Status: "failed", ErrorKind: tr.Error.Kind, Message: redactSensitiveText(tr.Error.Message)}
	} else {
		rec.event.Outcome = auditStatus{Status: "failed"}
	}
	return rec.finish(&targetConfig, nil)
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}
