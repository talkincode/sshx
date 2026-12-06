package app

import (
	"fmt"
	"strings"
	"time"

	"github.com/talkincode/sshx/internal/execution"
	"github.com/talkincode/sshx/internal/sshclient"
	"github.com/talkincode/sshx/pkg/errutil"
)

func parseFileVerifyArgs(config *sshclient.Config, args []string) {
	config.Mode = "file"
	if len(args) == 0 || args[0] != "verify" {
		config.ArgumentError = "specify file verify"
		return
	}
	for _, arg := range args[1:] {
		key, value, hasValue := strings.Cut(arg, "=")
		switch {
		case applyLifecycleFlag(config, arg), applyBindFlag(config, arg), applyViaFlag(config, arg):
		case hasValue && (key == "-h" || key == "--host" || key == "--target"):
			config.Host = value
		case hasValue && (key == "-p" || key == "--port"):
			config.Port = value
		case hasValue && (key == "-u" || key == "--user"):
			config.User, config.UserSet = value, true
		case hasValue && (key == "-i" || key == "--key"):
			config.KeyPath, config.UseKeyAuth = value, true
		case hasValue && key == "--ssh-password-key":
			config.SSHPasswordKey = value
		case hasValue && key == "--known-hosts":
			config.KnownHostsPath = value
		case arg == "--no-key", arg == "--password-only":
			config.UseKeyAuth, config.KeyPath = false, ""
		case arg == "--key-auth":
			config.UseKeyAuth = true
		case arg == "--accept-unknown-host":
			config.AcceptUnknownHost = true
		case arg == "--insecure-hostkey":
			config.AllowInsecureHostKey = true
		case arg == "--strict-host-key":
			config.AllowInsecureHostKey = false
		case arg == "--dry-run":
			config.DryRun = true
		case arg == "--json":
			config.JSONOutput = true
		case arg == "--no-audit":
			config.AuditEnabled = false
		case hasValue && key == "--audit-output":
			config.AuditOutput = value
		case hasValue && key == "--timeout":
			timeout, parseErr := parseTimeout(value)
			if parseErr != nil || timeout < 0 {
				config.ArgumentError = "invalid --timeout value"
				return
			}
			config.Timeout = timeout
		case hasValue && key == "--path":
			config.RemotePath = value
		case hasValue && (key == "--before-sha256" || key == "--after-sha256"):
			digest, parseErr := sshclient.NormalizeApplySHA256(value)
			if parseErr != nil || digest == "" {
				config.ArgumentError = key + " requires a 64-character SHA-256 hex digest"
				return
			}
			if key == "--before-sha256" {
				config.FileBeforeSHA256 = digest
			} else {
				config.FileAfterSHA256 = digest
			}
		default:
			config.ArgumentError = fmt.Sprintf("unknown file verify option %q", key)
			return
		}
	}
}

func validateFileVerifyConfig(config *sshclient.Config) error {
	if strings.TrimSpace(config.RemotePath) == "" || strings.ContainsRune(config.RemotePath, 0) {
		return fmt.Errorf("--path must name one remote file")
	}
	if (config.FileBeforeSHA256 == "") != (config.FileAfterSHA256 == "") {
		return fmt.Errorf("provide --before-sha256 and --after-sha256 together, or omit both to read the current digest")
	}
	if config.Timeout < 0 {
		return fmt.Errorf("invalid --timeout value")
	}
	return nil
}

type fileVerification struct {
	State    string `json:"file_state"`
	Before   string `json:"before_sha256,omitempty"`
	Expected string `json:"expected_sha256,omitempty"`
	Observed string `json:"observed_sha256,omitempty"`
}

func (file *fileVerification) compare(digest string) {
	file.Observed = digest
	switch {
	case file.Expected == "":
		file.State = "observed"
	case digest == file.Expected:
		file.State = "new"
	case digest == file.Before:
		file.State = "old"
	default:
		file.State = "diverged"
	}
}

func handleFileVerify(config *sshclient.Config, audit *auditRecorder) (err error) {
	start := time.Now()
	file := fileVerification{
		State: "unreadable", Before: config.FileBeforeSHA256, Expected: config.FileAfterSHA256,
	}
	auth := sshclient.AuthMethodUnknown
	phase, completion := "connect", execution.CompletionNotStarted
	finish := func(operationErr error) error {
		return finishFileVerify(config, audit, file, auth, phase, completion, time.Since(start), operationErr)
	}
	client, err := sshclient.NewSSHClient(config)
	if err != nil {
		return finish(err)
	}
	defer errutil.HandleCloseError(&err, client)
	connectErr := client.Connect()
	recordConnectedHops(config, client)
	auth = client.AuthMethodUsed()
	if connectErr != nil {
		return finish(connectErr)
	}

	phase = "verify"
	digest, readErr := client.ObserveRegularFile(config.RemotePath)
	if readErr != nil {
		switch execution.Classify(readErr) {
		case "not_found", "permission_denied", "not_regular", "file_changed":
			completion = execution.CompletionCompleted
		default:
			completion = execution.CompletionUnknown
		}
		return finish(readErr)
	}
	completion = execution.CompletionCompleted
	file.compare(digest)
	if file.State == "old" || file.State == "diverged" {
		return finish(&execution.BoundaryError{
			Kind: "verification_failed", Message: fmt.Sprintf("remote file content state is %s", file.State),
		})
	}
	phase = "complete"
	return finish(nil)
}

func finishFileVerify(config *sshclient.Config, audit *auditRecorder, file fileVerification, auth sshclient.AuthMethod, phase, completion string, duration time.Duration, operationErr error) error {
	exitCode := 0
	kind := execution.Classify(operationErr)
	verifyStatus := "not_performed"
	if file.State == "new" {
		verifyStatus = "passed"
	} else if kind == "verification_failed" {
		verifyStatus = "failed"
	}
	if operationErr != nil {
		exitCode = -1
	}
	if audit != nil {
		audit.event.FileVerify = &file
		audit.event.AuthMethod = string(auth)
		if operationErr == nil {
			audit.event.Outcome = auditStatus{Status: "success"}
		} else {
			audit.recordFailure(config, auth, kind, operationErr)
		}
	}

	result := struct {
		fileVerification
		Action         string                `json:"action"`
		Host           string                `json:"host"`
		Port           string                `json:"port"`
		User           string                `json:"user"`
		RemotePath     string                `json:"remote_path"`
		Success        bool                  `json:"success"`
		Phase          string                `json:"phase"`
		Completion     string                `json:"completion"`
		ExitCode       int                   `json:"exit_code"`
		ErrorKind      string                `json:"error_kind,omitempty"`
		Error          string                `json:"error,omitempty"`
		DurationMS     int64                 `json:"duration_ms"`
		AuthMethod     sshclient.AuthMethod  `json:"auth_method"`
		ChangeState    string                `json:"change_state"`
		Verified       bool                  `json:"verified"`
		Verification   string                `json:"verification"`
		Postconditions []execution.Condition `json:"postconditions,omitempty"`
	}{
		fileVerification: file, Action: "file-verify", Host: config.Host, Port: config.Port, User: config.User,
		RemotePath: config.RemotePath, Success: operationErr == nil, Phase: phase, Completion: completion,
		ExitCode: exitCode, ErrorKind: kind, DurationMS: duration.Milliseconds(), AuthMethod: auth,
		ChangeState: "unchanged", Verified: file.State == "new", Verification: verifyStatus,
	}
	if operationErr != nil {
		result.Error = redactError(operationErr)
	}
	if file.Observed != "" {
		digestStatus := verifyStatus
		if file.State == "observed" {
			digestStatus = "passed"
		}
		result.Postconditions = []execution.Condition{{
			Kind: "file_sha256", Subject: config.RemotePath, Expected: file.Expected,
			Observed: file.Observed, Status: digestStatus,
		}}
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
	if file.Observed != "" {
		fmt.Printf("Remote file %q: %s (sha256 %s)\n", config.RemotePath, file.State, file.Observed)
	}
	return operationErr
}
