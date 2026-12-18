package app

import (
	"fmt"
	"strings"
	"time"

	"github.com/talkincode/sshx/internal/execution"
	"github.com/talkincode/sshx/internal/ros"
	"github.com/talkincode/sshx/internal/sshclient"
	"github.com/talkincode/sshx/pkg/errutil"
	"github.com/talkincode/sshx/pkg/logger"
)

const rosVerifyAction = "ros-verify"

// Keep the object identity and the state in the audit event. The property
// values themselves can contain sensitive comments.
type rosVerifySubject struct {
	Type       string   `json:"object_type,omitempty"`
	Name       string   `json:"object_name,omitempty"`
	ID         string   `json:"object_id,omitempty"`
	Properties []string `json:"properties,omitempty"`
	State      string   `json:"object_state,omitempty"`
}

type rosVerifyResult struct {
	rosJSONResult
	rosVerifySubject
	Before   map[string]string `json:"before_properties,omitempty"`
	Expected map[string]string `json:"expected_properties,omitempty"`
	Observed map[string]string `json:"observed_properties,omitempty"`
}

func handleROSVerify(config *sshclient.Config, audit *auditRecorder, start time.Time) (err error) {
	setROSOperation(config, rosVerifyAction, "ros verify", false, false, false)
	meta := &preparedFrom(config).meta
	meta.ChangeState = "unchanged"
	meta.Verification = "not_performed"
	if config.Timeout == 0 {
		config.Timeout = 30 * time.Second
	}
	result := rosVerifyResult{
		rosJSONResult: rosJSONResult{
			SchemaVersion: "roswire.verify.v1", Action: rosVerifyAction,
			Command: config.Command, AuthMethod: string(sshclient.AuthMethodUnknown),
			Phase: execution.PhaseAdmission, Completion: execution.CompletionNotStarted,
		},
		rosVerifySubject: rosVerifySubject{State: "unreadable"},
	}
	finish := func(verifyErr error) error {
		result.Host, result.Port, result.User = config.Host, config.Port, config.User
		result.DurationMs = time.Since(start).Milliseconds()
		result.Status, result.Success, result.ExitCode = "ok", true, 0
		if verifyErr != nil {
			verifyErr = redactROSError(verifyErr, false)
			result.Status, result.Success, result.ExitCode = "error", false, -1
			result.ErrorKind, result.Error = execution.Classify(verifyErr), verifyErr.Error()
		}
		if audit != nil {
			audit.event.ROSVerify = &result.rosVerifySubject
			audit.event.AuthMethod = result.AuthMethod
			if verifyErr != nil {
				audit.recordFailure(config, sshclient.AuthMethod(result.AuthMethod), result.ErrorKind, verifyErr)
			}
		}
		if !config.JSONOutput && result.Observed != nil {
			fmt.Printf("RouterOS %s %q: %s\n", result.Type, result.Name, result.State)
			for _, key := range result.Properties {
				fmt.Printf("  %s = %q\n", key, result.Observed[key])
			}
		}
		return finishOperation(config, audit, result, verifyErr)
	}

	if config.ArgumentError != "" {
		return finish(fmt.Errorf("%w: %s", execution.ErrConfig, config.ArgumentError))
	}
	if config.ROSAllowWrite || config.Force || config.AllowNonAtomic || config.BypassReason != "" ||
		config.ROSSource != "" || config.ROSCleanup || config.ROSCompact || config.ROSIncludeRemote || config.ROSRaw {
		return finish(fmt.Errorf("%w: ros verify accepts read-only object options", execution.ErrConfig))
	}
	if config.Host == "" || config.Timeout < 0 {
		return finish(fmt.Errorf("%w: ros verify requires a host and a non-negative timeout", execution.ErrConfig))
	}

	request, parseErr := ros.ParseVerify(config.ROSTokens)
	if parseErr != nil {
		return finish(fmt.Errorf("%w: %s", execution.ErrConfig, parseErr))
	}
	command, buildErr := ros.BuildVerifyCommand(request)
	if buildErr != nil {
		return finish(fmt.Errorf("%w: %s", execution.ErrConfig, buildErr))
	}
	result.Type, result.Name, result.Properties = request.Type, redactROSOutput(request.Name), request.Properties
	result.Before, result.Expected = redactROSProperties(request.Before), redactROSProperties(request.After)
	if config.DryRun {
		return encodeJSON(map[string]any{
			"schema_version": "roswire.verify.plan.v1", "dry_run": true, "action": rosVerifyAction,
			"object_type": result.Type, "object_name": result.Name, "properties": result.Properties,
			"before_properties": result.Before, "expected_properties": result.Expected,
			"risk": execution.RiskRead, "effects": execution.Effects{},
			"will_connect": false, "will_modify_routeros": false,
		})
	}

	if !isIPAddress(config.Host) {
		if resolveErr := resolveHostFromSettings(config); resolveErr != nil {
			logger.GetLogger().Info("Note: Could not find host '%s' in settings, using as hostname directly", config.Host)
		}
	}
	result.Phase = execution.PhaseConnect
	client, clientErr := newROSClient(config)
	if clientErr != nil {
		return finish(fmt.Errorf("%w: create RouterOS SSH client: %w", execution.ErrConfig, clientErr))
	}
	defer errutil.HandleCloseError(&err, client)
	connectErr := client.Connect()
	recordConnectedHops(config, client)
	result.AuthMethod = string(client.AuthMethodUsed())
	if connectErr != nil {
		return finish(connectErr)
	}

	result.Phase = "verify"
	read, runErr := client.RunCommandWithInput(command, nil)
	if read.Started || read.ExitObserved {
		executed := true
		result.Executed = &executed
	}
	if read.ExitObserved {
		result.RemoteExitCode = &read.ExitCode
	}
	result.Completion = execution.CompletionForAttempt(result.Phase, execution.Classify(runErr), read.StartAttempted, read.Started, read.ExitObserved)
	if runErr != nil {
		return finish(runErr)
	}
	if readErr := checkROSVerifyReceipt(read); readErr != nil {
		return finish(readErr)
	}
	observation, readErr := ros.ParseVerifyOutput(request, read.Stdout)
	if readErr != nil {
		return finish(&execution.BoundaryError{Kind: execution.ErrorKindProtocol, Message: "invalid RouterOS verification response: " + readErr.Error()})
	}
	switch observation.State {
	case "missing":
		return finish(&execution.BoundaryError{Kind: "not_found", Message: "no RouterOS object has the requested name"})
	case "ambiguous":
		return finish(&execution.BoundaryError{Kind: "ambiguous_target", Message: "more than one RouterOS object has the requested name"})
	}

	result.State, result.ID, result.Observed = observation.State, observation.ID, redactROSProperties(observation.Values)
	recordROSVerifyConditions(meta, request, observation.Values)
	if result.State == "old" || result.State == "diverged" {
		meta.Verification = "failed"
		return finish(&execution.BoundaryError{Kind: "verification_failed", Message: "RouterOS object state is " + result.State})
	}
	if result.State == "new" {
		meta.Verified, meta.Verification = true, "passed"
	}
	result.Phase, result.Completion = "complete", execution.CompletionCompleted
	return finish(nil)
}

func checkROSVerifyReceipt(result sshclient.ExecResult) error {
	if result.StdoutTruncated || result.StderrTruncated {
		return &execution.BoundaryError{Kind: execution.ErrorKindProtocol, Message: "RouterOS verification output was truncated"}
	}
	for _, output := range []string{result.Stdout, result.Stderr} {
		for line := range strings.SplitSeq(output, "\n") {
			message := strings.ToLower(strings.TrimSpace(line))
			if strings.HasPrefix(message, "not enough permissions") || strings.HasPrefix(message, "failure: not enough permissions") {
				return &execution.BoundaryError{Kind: "permission_denied", Message: "RouterOS denied the verification read"}
			}
		}
		if ros.CommandDiagnostic(output) {
			return &execution.BoundaryError{Kind: "ros_command_error", Message: "RouterOS rejected the verification read"}
		}
	}
	if result.ExitCode != 0 {
		return &execution.BoundaryError{Kind: "ros_exit_error", Message: fmt.Sprintf("RouterOS verification exited with status %d", result.ExitCode)}
	}
	return nil
}

func redactROSProperties(values map[string]string) map[string]string {
	if values == nil {
		return nil
	}
	redacted := make(map[string]string, len(values))
	for key, value := range values {
		redacted[key] = redactROSOutput(value)
	}
	return redacted
}

func recordROSVerifyConditions(meta *execution.Metadata, request *ros.VerifyRequest, observed map[string]string) {
	for _, property := range request.Properties {
		condition := execution.Condition{
			Kind: "ros_property_sha256", Subject: property,
			Observed: execution.Digest([]byte(observed[property])), Status: "passed",
		}
		if expected, ok := request.After[property]; ok {
			condition.Expected = execution.Digest([]byte(expected))
			if observed[property] != expected {
				condition.Status = "failed"
			}
		}
		meta.Postconditions = append(meta.Postconditions, condition)
	}
}
