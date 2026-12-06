package app

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/talkincode/sshx/internal/execution"
	"github.com/talkincode/sshx/internal/sqlsafe"
	"github.com/talkincode/sshx/internal/sshclient"
)

func recordConnectedHops(config *sshclient.Config, client *sshclient.SSHClient) {
	recordConnectedHopsAs(config, client, "target")
}

func recordConnectedHopsAs(config *sshclient.Config, client *sshclient.SSHClient, targetRole string) {
	if client == nil {
		return
	}
	if targetRole == "" {
		targetRole = "target"
	}
	for _, hop := range client.Hops() {
		role := hop.Role
		if role == "" || role == "target" {
			role = targetRole
		}
		p := preparedFrom(config)
		if p != nil {
			p.meta.Peers = append(p.meta.Peers, execution.PeerIdentity{
				Role: role, Address: hop.PeerAddress, HostKeyFingerprint: hop.HostKeyFingerprint,
				AuthMethod: hop.AuthMethod, User: hop.User,
			})
		}
		if p != nil && p.audit != nil && role == "target" {
			p.audit.recordPeer(client)
		}
	}
	if prepared := preparedFrom(config); prepared != nil && prepared.audit != nil {
		prepared.audit.recordHops(client)
	}
}

func reportPlanFailure(config *sshclient.Config, audit *auditRecorder, err error) error {
	if preparedFrom(config) == nil {
		attachPrepared(config, &preparedOperation{meta: execution.NewMetadata(nil, config.ExecutionID), audit: audit})
	}
	kind := execution.Classify(err)
	if audit != nil {
		audit.recordFailure(config, sshclient.AuthMethodUnknown, kind, err)
	}
	result := map[string]any{
		"schema_version": execution.ResultSchemaVersion, "success": false, "status": "failed",
		"host": config.Host, "port": config.Port, "user": config.User,
		"action": config.Mode, "phase": "admission", "completion": execution.CompletionNotStarted,
		"exit_code": -1, "error_kind": kind, "error": redactError(err),
		"duration_ms": int64(0), "auth_method": "unknown", "stdout": "", "stderr": "",
	}
	if config.Mode == "ssh" {
		result["command"] = redactSensitiveText(config.Command)
	}
	var value any = result
	switch config.Mode {
	case "apply":
		run := &applyRun{config: config, start: time.Now(), phase: "classify", payload: config.PreparedPayload}
		value = run.baseResult(false, -1, kind, err)
	case "sql":
		run := &sqlRun{config: config, start: time.Now(), phase: "classify"}
		if classification, classifyErr := sqlsafe.ClassifyFor(config.SQLEngine, config.SQLStatement); classifyErr == nil {
			run.cls = classification
		}
		if prepared := preparedFrom(config); prepared != nil && prepared.preview.SQL != nil {
			preview := prepared.preview.SQL
			if preview.BackupKind != "" && preview.BackupKind != string(sqlsafe.BackupNone) {
				run.backup = &sqlBackupJSON{
					Kind: preview.BackupKind, Table: preview.Table,
					ReasonCode: preview.BackupReasonCode, Reason: preview.BackupReason,
				}
			}
		}
		failure := run.baseResult()
		if failure.Backup != nil {
			failure.Evidence.BackupStatus = "not_performed"
		}
		failure.ExitCode, failure.ErrorKind, failure.Error = -1, kind, redactError(err)
		value = failure
	case "docker":
		result["action"] = dockerAction(config)
		result["docker"] = newDockerOperation(config)
		result["executed"] = false
		result["change_state"] = "unchanged"
	case "file":
		result["action"] = "file-verify"
		result["remote_path"] = config.RemotePath
		result["file_state"] = "unreadable"
		result["executed"] = false
		result["change_state"] = "unchanged"
	case "inspect":
		result["capability"] = config.InspectCapability
	case "text":
		run := &textRun{config: config, start: time.Now(), phase: "classify"}
		value = run.baseResult(false, -1, kind, err)
	}
	if !config.JSONOutput && !config.JSONLOutput {
		if _, finalizeErr := finalizeLifecycle(config, value); finalizeErr != nil {
			return finalizeErr
		}
		return err
	}
	if emitErr := emitLifecycleJSON(config, value); emitErr != nil {
		return emitErr
	}
	return ErrReported
}

// emitLifecycleJSON projects shared evidence additively onto legacy envelopes.
// It never changes existing field types or includes raw output in the digest.
func emitLifecycleJSON(config *sshclient.Config, value any) error {
	document, err := finalizeLifecycle(config, value)
	if err != nil {
		return err
	}
	// Write the human-readable mirror first so the JSON document stays the last
	// line a caller that merges stderr into stdout would have to parse. --quiet
	// suppresses the mirror without touching the document.
	reportPolicyRejection(noticeWriter(config), document)
	if err := encodeJSON(document); err != nil {
		return fmt.Errorf("%w: deliver execution result: %w", execution.ErrLocalIO, err)
	}
	return nil
}

// reportPolicyRejection mirrors a blocked admission decision to stderr. The
// rejection predicate is machine-readable (exit_code=-1, error_kind=blocked,
// phase=admission, executed=false) but lives inside the stdout document, which
// callers that surface only stdout/stderr used to read as a silent refusal.
// stdout keeps exactly one JSON document, so --json stays machine-parsable.
func reportPolicyRejection(w io.Writer, document map[string]json.RawMessage) {
	if documentString(document, "error_kind") != execution.ErrorKindBlocked {
		return
	}
	phase := documentString(document, "phase")
	if phase == "" {
		phase = execution.PhaseAdmission
	}
	executed := strings.TrimSpace(string(document["executed"]))
	if executed != "true" {
		executed = "false"
	}
	exitCode := -1
	if raw, ok := document["exit_code"]; ok {
		_ = json.Unmarshal(raw, &exitCode) //nolint:errcheck // only reads the optional numeric projection
	}
	writeDiagnosticNote(w, "sshx: blocked by safety policy (phase=%s, error_kind=%s, executed=%s, exit_code=%d); no remote command ran\n",
		phase, execution.ErrorKindBlocked, executed, exitCode)
	if reason := flattenPolicyReason(documentErrorMessage(document)); reason != "" {
		writeDiagnosticNote(w, "sshx: block reason: %s\n", reason)
	}
}

// flattenPolicyReason collapses a multi-line policy message into one greppable
// line.
func flattenPolicyReason(message string) string {
	parts := strings.Split(message, "\n")
	kept := make([]string, 0, len(parts))
	for _, part := range parts {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			kept = append(kept, trimmed)
		}
	}
	return strings.Join(kept, " | ")
}

func documentString(document map[string]json.RawMessage, key string) string {
	var text string
	if raw, ok := document[key]; ok {
		_ = json.Unmarshal(raw, &text) //nolint:errcheck // only reads optional string projections
	}
	return text
}

func documentErrorMessage(document map[string]json.RawMessage) string {
	raw, ok := document["error"]
	if !ok {
		return ""
	}
	var message string
	if err := json.Unmarshal(raw, &message); err == nil {
		return message
	}
	var info struct {
		Message string `json:"message"`
	}
	if err := json.Unmarshal(raw, &info); err != nil {
		return ""
	}
	return info.Message
}

func finalizeLifecycle(config *sshclient.Config, value any) (map[string]json.RawMessage, error) {
	data, err := marshalLifecycleValue(value)
	if err != nil {
		return nil, fmt.Errorf("encode execution result: %w", err)
	}
	var document map[string]json.RawMessage
	if decodeErr := json.Unmarshal(data, &document); decodeErr != nil {
		return nil, fmt.Errorf("decode execution result envelope: %w", decodeErr)
	}
	if document == nil {
		return nil, fmt.Errorf("execution result must be an object")
	}
	p := preparedFrom(config)
	meta := execution.NewMetadata(nil, config.ExecutionID)
	if p != nil {
		meta = p.meta
		if meta.ExecutionID == "" {
			meta = execution.NewMetadata(p.plan, config.ExecutionID)
		}
	}
	if meta.Risk == "" {
		action := config.Mode
		var useSudo bool
		if action == "ssh" {
			action = "command"
		}
		if action == "sftp" {
			action = config.SftpAction
		}
		if action == "docker" {
			action, useSudo = dockerAction(config), config.DockerUseSudo
		}
		if action == "file" {
			action = "file-verify"
		}
		meta.Risk, meta.Effects = execution.ClassifyRisk(action, config.Command, useSudo)
	}
	for key, dst := range map[string]any{
		"change_state": &meta.ChangeState, "executed": &meta.Executed, "verified": &meta.Verified,
		"verification": &meta.Verification, "preconditions": &meta.Preconditions, "postconditions": &meta.Postconditions,
	} {
		if raw, ok := document[key]; ok {
			if decodeErr := json.Unmarshal(raw, dst); decodeErr != nil {
				return nil, fmt.Errorf("decode result %s: %w", key, decodeErr)
			}
		}
	}
	stringField := func(key string) string {
		return documentString(document, key)
	}
	code := -1
	if raw, ok := document["exit_code"]; ok {
		if decodeErr := json.Unmarshal(raw, &code); decodeErr != nil {
			return nil, fmt.Errorf("decode result exit_code: %w", decodeErr)
		}
	}
	status, phase, completion := stringField("status"), stringField("phase"), stringField("completion")
	if status != execution.StatusSucceeded && status != execution.StatusFailed && status != execution.StatusSkipped {
		status = "failed"
		if code == 0 && stringField("error_kind") == "" {
			status = "succeeded"
		}
	}
	if completion == "" {
		if code >= 0 {
			completion = execution.CompletionCompleted
		} else {
			completion = execution.CompletionUnknown
		}
	}
	if !meta.Effects.Unknown && !meta.Effects.RemoteWrite && !meta.Effects.LocalWrite {
		meta.ChangeState = "unchanged"
	}
	if observed := stringField("after_sha256"); observed != "" && len(meta.Postconditions) == 0 {
		meta.Postconditions = append(meta.Postconditions, execution.Condition{
			Kind: "sha256", Subject: config.RemotePath, Expected: stringField("payload_sha256"),
			Observed: observed, Status: meta.Verification,
		})
	}
	meta.ObserveContext(config.Context)
	meta.Finish(status, phase, completion, code, stringField("error_kind"))
	if p != nil {
		p.meta = meta
	}
	fields, err := marshalLifecycleValue(meta)
	if err != nil {
		return nil, fmt.Errorf("encode execution metadata: %w", err)
	}
	var additions map[string]json.RawMessage
	if decodeErr := json.Unmarshal(fields, &additions); decodeErr != nil {
		return nil, decodeErr
	}
	for key, raw := range additions {
		document[key] = raw
	}
	if _, ok := document["schema_version"]; !ok {
		document["schema_version"] = json.RawMessage(`"sshx.result.v1"`)
	}
	persistenceStatus := "disabled"
	if p != nil && p.audit != nil {
		p.audit.event.Metadata = meta
		p.audit.event.CancellationCause, p.audit.event.DeadlineScope = meta.CancellationCause, meta.DeadlineScope
		p.audit.event.Phase, p.audit.event.Completion = phase, completion
		p.audit.event.ExitCode = &code
		if p.audit.event.Outcome.Status == "" {
			auditOutcome := "failure"
			if status == execution.StatusSucceeded {
				auditOutcome = "success"
			}
			p.audit.event.Outcome = auditStatus{Status: auditOutcome, ErrorKind: stringField("error_kind"), Message: redactSensitiveText(stringField("error"))}
		}
		if auditErr := p.audit.finish(config, nil); auditErr != nil {
			persistenceStatus = "failed"
		} else {
			persistenceStatus = "written"
		}
	}
	statusJSON, err := json.Marshal(persistenceStatus)
	if err != nil {
		return nil, err
	}
	document["audit_status"] = statusJSON
	return document, nil
}

func finishOperation(config *sshclient.Config, audit *auditRecorder, result any, operationErr error) error {
	if audit != nil && operationErr != nil {
		audit.recordFailure(config, sshclient.AuthMethodUnknown, execution.Classify(operationErr), operationErr)
	}
	if config.JSONOutput {
		if err := emitLifecycleJSON(config, result); err != nil {
			return err
		}
		if operationErr != nil {
			return ErrReported
		}
		return nil
	}
	if _, err := finalizeLifecycle(config, result); err != nil {
		return err
	}
	return operationErr
}

func operationContextError(config *sshclient.Config) error {
	if config.Context == nil {
		return nil
	}
	if err := config.Context.Err(); err != nil {
		return err
	}
	return nil
}

func marshalLifecycleValue(value any) ([]byte, error) {
	var output bytes.Buffer
	encoder := json.NewEncoder(&output)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return nil, err
	}
	return output.Bytes(), nil
}
