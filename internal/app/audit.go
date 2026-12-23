package app

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/talkincode/sshx/internal/execution"
	"github.com/talkincode/sshx/internal/keyringstore"
	"github.com/talkincode/sshx/internal/sqlsafe"
	"github.com/talkincode/sshx/internal/sshclient"
)

const (
	auditSchemaVersion = "sshx.audit.v1"
	auditDirName       = "audit"
)

type auditStatus struct {
	Status    string `json:"status"`
	ErrorKind string `json:"error_kind,omitempty"`
	Message   string `json:"message,omitempty"`
}

type auditRedaction struct {
	Policy          string `json:"policy,omitempty"`
	Completeness    string `json:"completeness,omitempty"`
	SecretsRedacted bool   `json:"secrets_redacted"`
	StdoutOmitted   bool   `json:"stdout_omitted"`
	StderrOmitted   bool   `json:"stderr_omitted"`
}

type auditEvent struct {
	execution.Metadata

	SchemaVersion string `json:"schema_version"`
	EventID       string `json:"event_id"`
	Timestamp     string `json:"timestamp"`
	Version       string `json:"version,omitempty"`
	Actor         string `json:"actor,omitempty"`
	Entry         string `json:"entry,omitempty"`
	OS            string `json:"os"`
	Arch          string `json:"arch"`

	Mode              string `json:"mode"`
	AndroidName       string `json:"android_name,omitempty"`
	AndroidPort       int    `json:"adb_port,omitempty"`
	ConsolePort       string `json:"console_port,omitempty"`
	ConsoleName       string `json:"console_name,omitempty"`
	ConsoleWriteState string `json:"console_write_state,omitempty"`
	ConsoleTX         int    `json:"console_bytes_sent,omitempty"`
	ConsoleRX         int    `json:"console_bytes_received,omitempty"`
	Action            string `json:"action,omitempty"`

	HostInput          string     `json:"host_input,omitempty"`
	HostResolved       string     `json:"host_resolved,omitempty"`
	Port               string     `json:"port,omitempty"`
	User               string     `json:"user,omitempty"`
	HostName           string     `json:"host_name,omitempty"`
	HostType           string     `json:"host_type,omitempty"`
	HostDescSet        bool       `json:"host_description_set"`
	HostResolvedBy     string     `json:"host_resolved_by,omitempty"`
	Bind               string     `json:"bind,omitempty"`
	PeerAddress        string     `json:"peer_address,omitempty"`
	HostKeyFingerprint string     `json:"host_key_fingerprint,omitempty"`
	Via                string     `json:"via,omitempty"`
	Hops               []auditHop `json:"hops,omitempty"`
	HopsClosed         *bool      `json:"hops_closed,omitempty"`

	Docker     *dockerOperation  `json:"docker,omitempty"`
	FileVerify *fileVerification `json:"file_verify,omitempty"`
	ROSVerify  *rosVerifySubject `json:"ros_verify,omitempty"`
	Command    string            `json:"command,omitempty"`
	SftpAction string            `json:"sftp_action,omitempty"`
	LocalPath  string            `json:"local_path,omitempty"`
	RemotePath string            `json:"remote_path,omitempty"`

	TransferSource    string `json:"transfer_source,omitempty"`
	TransferDest      string `json:"transfer_destination,omitempty"`
	PluginID          string `json:"plugin_id,omitempty"`
	PluginDigest      string `json:"plugin_digest,omitempty"`
	PluginTrusted     bool   `json:"plugin_trusted,omitempty"`
	CacheMode         string `json:"cache_mode,omitempty"`
	CacheHit          bool   `json:"cache_hit,omitempty"`
	ObservationStatus string `json:"observation_status,omitempty"`

	UseKeyAuth            bool   `json:"use_key_auth"`
	KeyPath               string `json:"key_path,omitempty"`
	PasswordProvided      bool   `json:"password_provided"`
	PasswordValueProvided bool   `json:"password_value_provided"`
	PasswordKey           string `json:"password_key,omitempty"`
	UsesSudo              bool   `json:"uses_sudo"`
	SudoKey               string `json:"sudo_key,omitempty"`
	SSHPasswordKey        string `json:"ssh_password_key,omitempty"`
	SQLPasswordKey        string `json:"sql_password_key,omitempty"`
	SQLUser               string `json:"sql_user,omitempty"`
	SQLHost               string `json:"sql_host,omitempty"`
	SQLPort               string `json:"sql_port,omitempty"`

	Timeout              string `json:"timeout,omitempty"`
	JSONOutput           bool   `json:"json_output"`
	UsePTY               bool   `json:"pty"`
	SafetyCheckEnabled   bool   `json:"safety_check_enabled"`
	Force                bool   `json:"force"`
	AcceptUnknownHost    bool   `json:"accept_unknown_host"`
	AllowInsecureHostKey bool   `json:"allow_insecure_host_key"`
	KnownHostsPath       string `json:"known_hosts_path,omitempty"`

	WouldReadSecret       bool   `json:"would_read_secret"`
	WouldWriteLocalState  bool   `json:"would_write_local_state"`
	WouldMutateRemote     bool   `json:"would_mutate_remote"`
	WouldWriteRemoteState bool   `json:"would_write_remote_state"`
	MayMutateKnownHosts   bool   `json:"may_mutate_known_hosts"`
	SecretBackend         string `json:"secret_backend,omitempty"`
	SecretUnlock          string `json:"secret_unlock,omitempty"`

	AuthMethod string         `json:"auth_method,omitempty"`
	ExitCode   *int           `json:"exit_code,omitempty"`
	DurationMs int64          `json:"duration_ms"`
	Outcome    auditStatus    `json:"outcome"`
	Redaction  auditRedaction `json:"redaction"`

	// Run-contract correlation fields (additive).
	RunID          string `json:"run_id,omitempty"`
	RequestID      string `json:"request_id,omitempty"`
	SelectorDigest string `json:"selector_digest,omitempty"`
	PayloadSHA256  string `json:"payload_sha256,omitempty"`
	ActionIntent   string `json:"action_intent,omitempty"`
	BypassReason   string `json:"bypass_reason,omitempty"`
	Concurrency    int    `json:"concurrency,omitempty"`
	FailureMode    string `json:"failure_mode,omitempty"`
	TargetCount    int    `json:"target_count,omitempty"`
	TargetIndex    *int   `json:"target_index,omitempty"`
	Completion     string `json:"completion,omitempty"`
	Phase          string `json:"phase,omitempty"`
	StopReason     string `json:"stop_reason,omitempty"`

	// Guarded SQL execution fields (Mode == "sql", additive). Literal values
	// and comments are removed; the digest correlates the exact input without
	// persisting credentials or personal data embedded in SQL.
	SQLEngine        string            `json:"sql_engine,omitempty"`
	SQLDatabase      string            `json:"sql_database,omitempty"`
	SQLStatement     string            `json:"sql_statement,omitempty"`
	SQLStatementHash string            `json:"sql_statement_sha256,omitempty"`
	SQLClass         string            `json:"sql_class,omitempty"`
	SQLVerb          string            `json:"sql_verb,omitempty"`
	SQLTable         string            `json:"sql_table,omitempty"`
	SQLHasWhere      bool              `json:"sql_has_where,omitempty"`
	SQLEstimatedRows *int64            `json:"sql_estimated_rows,omitempty"`
	SQLAffectedRows  *int64            `json:"sql_affected_rows,omitempty"`
	SQLBackupKind    string            `json:"sql_backup_kind,omitempty"`
	SQLBackupPath    string            `json:"sql_backup_path,omitempty"`
	SQLBackupRows    *int64            `json:"sql_backup_rows,omitempty"`
	SQLPhase         string            `json:"sql_phase,omitempty"`
	SQLDocker        string            `json:"sql_docker,omitempty"`
	SQLCredSource    string            `json:"sql_cred_source,omitempty"`
	SQLCredCache     string            `json:"sql_cred_cache,omitempty"`
	SQLEvidence      *sqlsafe.Evidence `json:"sql_evidence,omitempty"`

	ApplyExpectSHA256   string   `json:"apply_expect_sha256,omitempty"`
	ApplyPayloadHash    string   `json:"apply_payload_sha256,omitempty"`
	ApplyBeforeHash     string   `json:"apply_before_sha256,omitempty"`
	ApplyAfterHash      string   `json:"apply_after_sha256,omitempty"`
	ApplyBackupPath     string   `json:"apply_backup_path,omitempty"`
	ApplyChanged        bool     `json:"apply_changed,omitempty"`
	ApplyCreated        bool     `json:"apply_created,omitempty"`
	ApplyBackupVerified *bool    `json:"apply_backup_verified,omitempty"`
	ApplyMode           string   `json:"apply_mode,omitempty"`
	ApplyUID            *uint32  `json:"apply_uid,omitempty"`
	ApplyGID            *uint32  `json:"apply_gid,omitempty"`
	ApplyCleanupPending []string `json:"apply_cleanup_pending,omitempty"`
	ApplyReplaceMethod  string   `json:"apply_replace_method,omitempty"`
}

type auditRecorder struct {
	started        time.Time
	event          auditEvent
	completed      bool
	persisted      bool
	persistenceErr error
	// sudoKeyResolved marks an event whose sudo key was resolved per target, so
	// finish() does not overwrite it with the caller-level value.
	sudoKeyResolved bool
}

var (
	sensitiveQuotedAssignmentRE = regexp.MustCompile(`(?i)\b([a-z0-9_-]*(?:password|passwd|pwd|token|secret|api[_-]?key|access[_-]?key|authorization))=("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')`)
	sensitiveQuotedFlagRE       = regexp.MustCompile(`(?i)(--[a-z0-9_-]*(?:password|passwd|token|secret|api-key|access-key)(?:=|\s+))("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')`)
	sensitiveAssignmentRE       = regexp.MustCompile(`(?i)\b([a-z0-9_-]*(?:password|passwd|pwd|token|secret|api[_-]?key|access[_-]?key|authorization))=([^\s&;]+)`)
	sensitiveFlagRE             = regexp.MustCompile(`(?i)(--[a-z0-9_-]*(?:password|passwd|token|secret|api-key|access-key)(?:=|\s+))([^\s'"&;]+)`)
)

func newAuditRecorder(config *sshclient.Config) *auditRecorder {
	if config == nil || !config.AuditEnabled || config.DryRun {
		return nil
	}

	started := time.Now()
	recorder := &auditRecorder{
		started: started,
		event: auditEvent{
			Metadata:      execution.NewMetadata(nil, config.ExecutionID),
			SchemaVersion: auditSchemaVersion,
			EventID:       newAuditEventID(),
			Timestamp:     started.UTC().Format(time.RFC3339Nano),
			Version:       Version,
			Actor:         currentActor(),
			Entry:         currentEntry(),
			OS:            runtime.GOOS,
			Arch:          runtime.GOARCH,
			HostInput:     config.Host,
			Outcome:       auditStatus{Status: "started"},
			Redaction: auditRedaction{
				Policy: "sshx.secret-shapes.v2", Completeness: "best_effort",
				SecretsRedacted: true,
				StdoutOmitted:   true,
				StderrOmitted:   true,
			},
		},
	}
	recorder.refresh(config)
	return recorder
}

func (r *auditRecorder) recordCommandResult(config *sshclient.Config, authMethod sshclient.AuthMethod, res sshclient.ExecResult, dur time.Duration, errKind string, execErr error) {
	if r == nil {
		return
	}
	r.refresh(config)
	r.event.AuthMethod = string(authMethod)
	r.event.DurationMs = dur.Milliseconds()
	r.event.ExitCode = intPtr(res.ExitCode)
	r.recordCancellation(config, execErr)
	if execErr != nil {
		r.event.Outcome = auditStatus{
			Status:    "failure",
			ErrorKind: errKind,
			Message:   redactAuditText(config, execErr.Error()),
		}
		r.completed = true
		return
	}
	if res.ExitCode != 0 {
		r.event.Outcome = auditStatus{
			Status:    "failure",
			ErrorKind: "remote_exit",
			Message:   fmt.Sprintf("command exited with status %d", res.ExitCode),
		}
		r.completed = true
		return
	}
	r.event.Outcome = auditStatus{Status: "success"}
	r.completed = true
}

func (r *auditRecorder) recordFailure(config *sshclient.Config, authMethod sshclient.AuthMethod, kind string, err error) {
	if r == nil || r.completed {
		return
	}
	r.refresh(config)
	switch kind {
	case "blocked", "config", "plan_mismatch", "plan_unresolved":
		r.event.WouldReadSecret = false
		r.event.WouldMutateRemote = false
		r.event.MayMutateKnownHosts = false
	case "connect", "auth", "host_key":
		r.event.WouldMutateRemote = false
	}
	r.event.AuthMethod = string(authMethod)
	r.recordCancellation(config, err)
	r.event.ExitCode = intPtr(-1)
	r.event.Outcome = auditStatus{
		Status:    "failure",
		ErrorKind: kind,
		Message:   redactAuditText(config, redactError(err)),
	}
	r.completed = true
}

// sqlAuditMeta captures the guarded-SQL pipeline facts for one invocation.
type sqlAuditMeta struct {
	Evidence      *sqlsafe.Evidence `json:"evidence,omitempty"`
	Class         string
	Verb          string
	Table         string
	HasWhere      bool
	Phase         string
	Mutates       bool
	EstimatedRows *int64
	AffectedRows  *int64
	BackupKind    string
	BackupPath    string
	BackupRows    *int64
	CredSource    string
	CredCache     string
}

// recordSQLOutcome finalizes the audit event for one sql-mode invocation.
func (r *auditRecorder) recordSQLOutcome(config *sshclient.Config, authMethod sshclient.AuthMethod, meta sqlAuditMeta, exitCode int, errKind string, execErr error) {
	if r == nil {
		return
	}
	r.refresh(config)
	r.event.AuthMethod = string(authMethod)
	r.event.SQLClass = meta.Class
	r.event.SQLVerb = meta.Verb
	r.event.SQLTable = meta.Table
	r.event.SQLHasWhere = meta.HasWhere
	r.event.SQLPhase = meta.Phase
	r.event.SQLEstimatedRows = meta.EstimatedRows
	r.event.SQLAffectedRows = meta.AffectedRows
	r.event.SQLBackupKind = meta.BackupKind
	r.event.SQLBackupPath = meta.BackupPath
	r.event.SQLBackupRows = meta.BackupRows
	r.event.SQLDocker = config.SQLDockerContainer
	r.event.SQLCredSource = meta.CredSource
	r.event.SQLCredCache = meta.CredCache
	if meta.Evidence != nil {
		evidence := *meta.Evidence
		r.event.SQLEvidence = &evidence
	}
	r.event.WouldMutateRemote = meta.Mutates
	r.event.DurationMs = time.Since(r.started).Milliseconds()
	r.event.ExitCode = intPtr(exitCode)
	r.recordCancellation(config, execErr)
	if execErr != nil {
		r.event.Outcome = auditStatus{
			Status:    "failure",
			ErrorKind: errKind,
			Message:   redactAuditText(config, redactError(execErr)),
		}
	} else {
		r.event.Outcome = auditStatus{Status: "success"}
	}
	r.completed = true
}

func (r *auditRecorder) recordApplyOutcome(config *sshclient.Config, authMethod sshclient.AuthMethod, outcome *sshclient.ApplyOutcome, payload []byte, phase string, exitCode int, kind string, failErr error) {
	if r == nil {
		return
	}
	r.refresh(config)
	r.event.AuthMethod = string(authMethod)
	r.event.Phase = phase
	r.event.ActionIntent = "change"
	if payload != nil {
		r.event.ApplyPayloadHash = sshclient.SHA256Hex(payload)
		r.event.PayloadSHA256 = r.event.ApplyPayloadHash
	}
	r.event.ApplyExpectSHA256 = config.ApplyExpectSHA256
	if outcome != nil {
		if outcome.PayloadSHA256 != "" {
			r.event.ApplyPayloadHash = outcome.PayloadSHA256
			r.event.PayloadSHA256 = outcome.PayloadSHA256
		}
		if outcome.ExpectSHA256 != "" {
			r.event.ApplyExpectSHA256 = outcome.ExpectSHA256
		}
		r.event.ApplyBeforeHash = outcome.BeforeSHA256
		r.event.ApplyAfterHash = outcome.AfterSHA256
		r.event.ApplyBackupPath = outcome.BackupPath
		r.event.ApplyChanged = outcome.Changed
		r.event.ApplyCreated = outcome.Created
		backupVerified := outcome.BackupVerified
		r.event.ApplyBackupVerified = &backupVerified
		r.event.ApplyMode = outcome.Mode
		if outcome.UID != nil {
			uid := *outcome.UID
			r.event.ApplyUID = &uid
		}
		if outcome.GID != nil {
			gid := *outcome.GID
			r.event.ApplyGID = &gid
		}
		r.event.ApplyCleanupPending = append([]string(nil), outcome.CleanupPending...)
		r.event.ApplyReplaceMethod = outcome.ReplaceMethod
	}
	r.event.WouldMutateRemote = outcome != nil && outcome.Changed
	r.event.DurationMs = time.Since(r.started).Milliseconds()
	r.event.ExitCode = intPtr(exitCode)
	r.recordCancellation(config, failErr)
	if failErr != nil {
		r.event.Outcome = auditStatus{
			Status:    "failure",
			ErrorKind: kind,
			Message:   redactAuditText(config, redactError(failErr)),
		}
	} else {
		r.event.Outcome = auditStatus{Status: "success"}
	}
	r.completed = true
}

func (r *auditRecorder) finish(config *sshclient.Config, err error) error {
	if r == nil {
		return nil
	}
	if r.persisted || r.persistenceErr != nil {
		return r.persistenceErr
	}
	if r.event.ExecutionFingerprint != "" {
		switch r.event.Outcome.Status {
		case "success", "failure", "succeeded", "failed", "skipped":
			r.completed = true
		}
	}
	if !r.completed {
		r.refresh(config)
		r.recordCancellation(config, err)
		r.event.DurationMs = time.Since(r.started).Milliseconds()
		var exitErr *ExitError
		switch {
		case errors.As(err, &exitErr):
			r.event.ExitCode = intPtr(exitErr.Code)
			r.event.Outcome = auditStatus{
				Status:    "failure",
				ErrorKind: "remote_exit",
				Message:   redactAuditText(config, exitErr.Error()),
			}
		case config != nil && config.ReportedErrorKind != "":
			r.event.ExitCode = intPtr(-1)
			r.event.Outcome = auditStatus{
				Status:    "failure",
				ErrorKind: config.ReportedErrorKind,
				Message:   redactAuditText(config, config.ReportedError),
			}
		case err == nil:
			r.event.Outcome = auditStatus{Status: "success"}
		default:
			r.event.Outcome = auditStatus{
				Status:    "failure",
				ErrorKind: classifyError(err),
				Message:   redactAuditText(config, redactError(err)),
			}
		}
		r.completed = true
	}
	if len(r.event.Hops) > 0 && r.event.HopsClosed == nil {
		closed := true
		r.event.HopsClosed = &closed
		for i := range r.event.Hops {
			r.event.Hops[i].Closed = true
		}
	}
	r.persistenceErr = writeAuditEvent(config, r.event, r.started)
	r.persisted = r.persistenceErr == nil
	return r.persistenceErr
}

func (r *auditRecorder) refresh(config *sshclient.Config) {
	if r == nil || config == nil || r.completed {
		return
	}
	r.event.Mode = config.Mode
	r.event.Action = auditAction(config)
	r.event.HostResolved = config.Host
	r.event.Port = config.Port
	r.event.User = config.User
	r.event.Bind = config.Bind
	if r.event.Via == "" && config.Via != "" {
		r.event.Via = config.Via
	}
	r.event.HostName = config.HostName
	r.event.HostType = config.HostType
	r.event.HostDescSet = config.HostDescription != ""
	if r.event.HostInput != "" && r.event.HostResolved != "" && r.event.HostResolved != r.event.HostInput {
		r.event.HostResolvedBy = "settings"
	}
	r.event.Command = redactAuditText(config, config.Command)
	if r.event.PlanHash == "" {
		r.event.PlanHash = config.PlanHash
	}
	if r.event.ExecutionID == "" {
		r.event.ExecutionID = config.ExecutionID
	}
	if r.event.Risk == "" || (config.Mode == "console" && r.event.ExecutionFingerprint == "") {
		r.event.Risk = execution.Risk(config.Risk)
		if risk, effects, local := auditLocalManagementEffects(config); local && r.event.Risk == "" {
			r.event.Risk, r.event.Effects = risk, effects
		}
	}
	if r.event.HostKeyFingerprint == "" {
		r.event.HostKeyFingerprint = config.HostKeyFingerprint
	}
	r.event.BypassReason = redactAuditText(config, config.BypassReason)
	if config.Mode == "sql" {
		r.event.SQLEngine = config.SQLEngine
		r.event.SQLDatabase = config.SQLDatabase
		r.event.SQLStatement = sqlsafe.RedactForAudit(config.SQLStatement)
		r.event.SQLStatementHash = sqlStatementDigest(config.SQLStatement)
	}
	if config.Mode == "plugin" {
		r.event.PluginID = config.PluginID
	}

	if config.Mode == "inspect" {
		r.event.PluginID = config.InspectCapability
		r.event.CacheMode = config.InspectCacheMode
		if prepared := preparedFrom(config); prepared != nil && prepared.plugin != nil {
			r.event.PluginDigest = prepared.plugin.Digest
			r.event.PluginTrusted = prepared.plugin.Trusted
		}
	}
	r.event.SftpAction = config.SftpAction
	r.event.LocalPath = config.LocalPath
	r.event.RemotePath = config.RemotePath
	if config.Mode == "transfer" {
		r.event.TransferSource = formatTransferEndpoint(config.TransferSrcHost, config.TransferSrcPath)
		r.event.TransferDest = formatTransferEndpoint(config.TransferDstHost, config.TransferDstPath)
	}
	r.event.UseKeyAuth = config.UseKeyAuth
	r.event.KeyPath = config.KeyPath
	r.event.PasswordProvided = config.Password != ""
	r.event.PasswordValueProvided = config.PasswordValue != ""
	r.event.PasswordKey = config.PasswordKey
	r.event.SSHPasswordKey = config.SSHPasswordKey
	r.event.SQLPasswordKey = config.SQLPasswordKey
	r.event.SQLUser = config.SQLUser
	r.event.SQLHost = config.SQLHost
	r.event.SQLPort = config.SQLPort
	r.event.UsesSudo = sshclient.CommandUsesSudo(config.Command)
	if config.Mode == "docker" {
		r.event.UsesSudo = config.DockerUseSudo
		if r.event.Docker == nil {
			r.event.Docker = newDockerOperation(config)
		}
	}
	if config.Mode == "apply" {
		r.event.UsesSudo = config.ApplyUseSudo
	}
	if config.Mode == "sql" {
		r.event.UsesSudo = config.SQLUseSudo
	}
	if config.Mode == "inspect" {
		r.event.UsesSudo = config.InspectUseSudo
		if prepared := preparedFrom(config); prepared != nil && prepared.plugin != nil {
			if useSudo, _, privilegeErr := inspectionPrivilege(config, prepared.plugin.Manifest); privilegeErr == nil {
				r.event.UsesSudo = useSudo
			}
		}
	}
	if config.Mode == "login" {
		r.event.UsesSudo = config.LoginUseSudo
		r.event.Command = ""
	}
	if !r.sudoKeyResolved {
		r.event.SudoKey = config.SudoKey
	}
	if config.Timeout > 0 {
		r.event.Timeout = config.Timeout.String()
	}
	r.event.JSONOutput = config.JSONOutput
	r.event.UsePTY = config.UsePTY || config.Mode == "login"
	r.event.SafetyCheckEnabled = config.SafetyCheck
	r.event.Force = config.Force
	r.event.AcceptUnknownHost = config.AcceptUnknownHost
	r.event.AllowInsecureHostKey = config.AllowInsecureHostKey
	r.event.KnownHostsPath = config.KnownHostsPath
	r.event.WouldReadSecret = auditWouldReadSecret(config)
	r.event.WouldWriteLocalState = auditWouldWriteLocalState(config)
	r.event.WouldMutateRemote = auditWouldMutateRemote(config)
	r.event.WouldWriteRemoteState = config.Mode == "inspect" && config.InspectCacheMode == "remote-prefer"
	r.event.MayMutateKnownHosts = modeUsesSSHConnection(config) && config.AcceptUnknownHost
	status := keyringstore.Inspect()
	r.event.SecretBackend = status.Backend
	if status.Unlock != keyringstore.UnlockNone {
		r.event.SecretUnlock = status.Unlock
	}
	if r.event.DurationMs == 0 {
		r.event.DurationMs = time.Since(r.started).Milliseconds()
	}
}

type auditHop struct {
	Role               string `json:"role"`
	Alias              string `json:"alias,omitempty"`
	Address            string `json:"address,omitempty"`
	Port               string `json:"port,omitempty"`
	User               string `json:"user,omitempty"`
	PeerAddress        string `json:"peer_address,omitempty"`
	HostKeyFingerprint string `json:"host_key_fingerprint,omitempty"`
	AuthMethod         string `json:"auth_method,omitempty"`
	Closed             bool   `json:"closed"`
}

func (r *auditRecorder) recordHops(client *sshclient.SSHClient) {
	if r == nil || client == nil {
		return
	}
	hops := client.Hops()
	if len(hops) == 0 {
		return
	}
	r.event.Hops = make([]auditHop, 0, len(hops))
	closed := true
	aliases := make([]string, 0, len(hops))
	for _, hop := range hops {
		r.event.Hops = append(r.event.Hops, auditHop{
			Role:               hop.Role,
			Alias:              hop.Alias,
			Address:            hop.Address,
			Port:               hop.Port,
			User:               hop.User,
			PeerAddress:        hop.PeerAddress,
			HostKeyFingerprint: hop.HostKeyFingerprint,
			AuthMethod:         hop.AuthMethod,
			Closed:             hop.Closed,
		})
		if hop.Role == "jump" {
			aliases = append(aliases, hop.Alias)
		}
		if !hop.Closed {
			closed = false
		}
	}
	if len(aliases) > 0 {
		r.event.Via = strings.Join(aliases, ",")
	}
	r.event.HopsClosed = &closed
}

func (r *auditRecorder) recordPeer(client *sshclient.SSHClient) {
	if r == nil || client == nil {
		return
	}
	r.event.PeerAddress = client.PeerAddress()
	r.event.HostKeyFingerprint = client.HostKeyFingerprint()
	r.event.AuthMethod = string(client.AuthMethodUsed())
}

func (r *auditRecorder) recordCancellation(config *sshclient.Config, err error) {
	if r == nil || err == nil {
		return
	}
	kind := classifyError(err)
	if errors.Is(err, context.Canceled) {
		kind = execution.ErrorKindCancelled
	} else if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, sshclient.ErrCommandTimeout) {
		kind = "timeout"
	}
	if kind != execution.ErrorKindCancelled && kind != "timeout" {
		return
	}
	if r.event.CancellationCause != "" {
		return
	}
	r.event.CancellationCause = kind
	// Scope is supplied by the owner of the budget; Config alone cannot
	// distinguish nested host/global deadlines reliably.
	if config != nil && config.Context != nil && config.Context.Err() != nil {
		r.event.CancellationCause = redactAuditText(config, context.Cause(config.Context).Error())
	}
}

func redactAuditText(config *sshclient.Config, value string) string {
	if config != nil {
		for _, secret := range []string{config.Password, config.SudoPassword, config.PasswordValue} {
			if secret != "" {
				value = strings.ReplaceAll(value, secret, "<redacted>")
			}
		}
	}
	return redactSensitiveText(value)
}

func sqlStatementDigest(statement string) string {
	sum := sha256.Sum256([]byte(statement))
	return fmt.Sprintf("%x", sum)
}

func writeAuditEvent(config *sshclient.Config, event auditEvent, now time.Time) error {
	dir, err := auditOutputDir(config)
	if err != nil {
		return auditIOError("resolve audit directory", "", err)
	}
	if mkdirErr := os.MkdirAll(dir, 0o700); mkdirErr != nil {
		return auditIOError("create audit directory", dir, mkdirErr)
	}
	path := filepath.Join(dir, fmt.Sprintf("sshx-%s.jsonl", now.Format("2006-01-02")))
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600) // #nosec G304 -- audit path is user-configurable by design.
	if err != nil {
		return auditIOError("open audit log", path, err)
	}
	enc := json.NewEncoder(file)
	enc.SetEscapeHTML(false)
	writeErr := enc.Encode(event)
	if writeErr == nil {
		writeErr = file.Sync()
	}
	return auditIOError("persist audit event", path, errors.Join(writeErr, file.Close()))
}

func auditOutputDir(config *sshclient.Config) (string, error) {
	if config != nil && config.AuditOutput != "" {
		return expandHome(config.AuditOutput)
	}
	settingsDir, err := GetSettingsDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(settingsDir, auditDirName), nil
}

func expandHome(path string) (string, error) {
	if path == "" || path[0] != '~' {
		return path, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("failed to get home directory: %w", err)
	}
	if path == "~" {
		return home, nil
	}
	if strings.HasPrefix(path, "~/") {
		return filepath.Join(home, path[2:]), nil
	}
	return path, nil
}

func auditAction(config *sshclient.Config) string {
	switch config.Mode {
	case "android":
		return config.AndroidAction
	case "console":
		return config.ConsoleAction
	case "ros":
		return config.ROSAction
	case "ssh":
		return "command"
	case "sftp":
		return config.SftpAction
	case "password":
		return config.PasswordAction
	case "host":
		return config.HostAction
	case "transfer":
		return "transfer"
	case "plugin":
		return config.PluginAction
	case "skill":
		return config.SkillAction
	case "inspect":
		return "inspect"
	case "sql":
		return "sql"
	case "apply":
		return "apply"
	case "file":
		return "file-verify"
	case "docker":
		return dockerAction(config)
	case "text":
		return "text"
	case "login":
		if config.LoginUseSudo {
			return "login-sudo"
		}
		return "login"
	default:
		return ""
	}
}

func formatTransferEndpoint(host, path string) string {
	if host == "" && path == "" {
		return ""
	}
	return host + ":" + path
}

func auditWouldReadSecret(config *sshclient.Config) bool {
	if modeUsesSSHConnection(config) && config.SSHPasswordKey != "" {
		return true
	}
	switch config.Mode {
	case "ssh":
		return sshclient.CommandAllowsSudoAutofill(config.Command) && config.SudoKey != ""
	case "password":
		return config.PasswordAction == "get" || config.PasswordAction == "check" || config.PasswordAction == "delete" || config.PasswordAction == "list"
	case "host":
		return config.HostAction == "test" || config.HostAction == "test-all"
	case "inspect":
		if prepared := preparedFrom(config); prepared != nil && prepared.plugin != nil {
			useSudo, _, privilegeErr := inspectionPrivilege(config, prepared.plugin.Manifest)
			return privilegeErr == nil && useSudo && config.SudoKey != ""
		}
		return config.InspectUseSudo && config.SudoKey != ""
	case "sql":
		return config.SQLPasswordKey != "" || config.SQLCredFrom != "" || (config.SQLUseSudo && config.SudoKey != "")
	case "apply":
		return config.ApplyUseSudo && config.SudoKey != ""
	case "docker":
		return config.DockerUseSudo && config.SudoKey != ""
	case "text":
		return config.TextUseSudo && config.SudoKey != ""
	case "console":
		if config.SSHPasswordKey != "" {
			return true
		}
		for _, hop := range config.JumpChain {
			if hop.SSHPasswordKey != "" {
				return true
			}
		}
		return false
	case "login":
		return config.SSHPasswordKey != ""
	default:
		return false
	}
}

func auditWouldWriteLocalState(config *sshclient.Config) bool {
	_, effects, local := auditLocalManagementEffects(config)
	return local && effects.LocalWrite
}

func auditLocalManagementEffects(config *sshclient.Config) (execution.Risk, execution.Effects, bool) {
	if config.Mode == "android" {
		risk, effects := androidEffects(config.AndroidAction)
		return risk, effects, true
	}
	if config.Mode == "console" && auditWouldMutateRemote(config) {
		return execution.RiskMutation, execution.Effects{RemoteWrite: true}, true
	}
	return execution.ClassifyLocalRisk(config.Mode, auditAction(config))
}

func auditWouldMutateRemote(config *sshclient.Config) bool {
	switch config.Mode {
	case "android":
		_, effects := androidEffects(config.AndroidAction)
		return effects.RemoteWrite
	case "console":
		return config.HostAlias != "" && (config.ConsoleAction == "open" || config.ConsoleAction == "request")
	case "ros":
		if p := preparedFrom(config); p != nil {
			return p.meta.Effects.RemoteWrite
		}
		return true
	case "ssh":
		return config.Command != ""
	case "sftp":
		return config.SftpAction == "upload" || config.SftpAction == "mkdir" || config.SftpAction == "remove"
	case "transfer":
		return true
	case "host":
		return config.HostAction == "test" || config.HostAction == "test-all"
	case "inspect":
		return config.InspectCacheMode == "remote-prefer"
	case "sql":
		// Conservative: refined by the sql handler once the statement class
		// is known (reads do not mutate).
		return true
	case "apply", "docker":
		return true
	case "login":
		return true
	default:
		return false
	}
}

var auditContinuationRE = regexp.MustCompile(`\\\r?\n[ \t]*`)
var auditAuthorizationRE = regexp.MustCompile(`(?i)(\bauthorization[=:][ \t]*)(?:"[^"\r\n]*"|'[^'\r\n]*'|(?:bearer|basic)[ \t]+[^\s'";]+|[^\s'";]+)`)

func redactSensitiveText(value string) string {
	if value == "" {
		return ""
	}
	value = auditContinuationRE.ReplaceAllString(value, "")
	value = auditAuthorizationRE.ReplaceAllString(value, "$1<redacted>")
	value = sensitiveQuotedAssignmentRE.ReplaceAllString(value, "$1=<redacted>")
	value = sensitiveQuotedFlagRE.ReplaceAllString(value, "$1<redacted>")
	value = sensitiveAssignmentRE.ReplaceAllString(value, "$1=<redacted>")
	value = sensitiveFlagRE.ReplaceAllString(value, "$1<redacted>")
	return value
}

func redactError(err error) string {
	if err == nil {
		return ""
	}
	return redactSensitiveText(err.Error())
}

func newAuditEventID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err == nil {
		return hex.EncodeToString(b[:])
	}
	return fmt.Sprintf("%d", time.Now().UnixNano())
}

func currentActor() string {
	for _, key := range []string{"USER", "USERNAME", "LOGNAME"} {
		if value := os.Getenv(key); value != "" {
			return value
		}
	}
	return ""
}

// currentEntry reports the invocation entry point declared by a wrapping sshx
// process (currently "mcp" for the stdio MCP server). It is audit metadata
// only: the value never participates in trust, safety, or credential
// decisions, and anything but a short lowercase token is ignored.
func currentEntry() string {
	value := os.Getenv("SSHX_ENTRY")
	if value == "" || len(value) > 32 {
		return ""
	}
	for _, r := range value {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' && r != '_' {
			return ""
		}
	}
	return value
}

func intPtr(value int) *int {
	return &value
}
