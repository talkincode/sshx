package app

import (
	"strings"
	"time"

	"github.com/talkincode/sshx/internal/execution"
	"github.com/talkincode/sshx/internal/ros"
	"github.com/talkincode/sshx/internal/sshclient"
)

func runROSCommand(client *sshclient.SSHClient, command string) (sshclient.ExecResult, error) {
	result, err := client.RunCommandWithInput(command, nil)
	rejected := ros.CommandDiagnostic(result.Stdout) || ros.CommandDiagnostic(result.Stderr)
	envValues := ros.ReferencesContainerEnvs(command)
	if err == nil && rejected {
		message := redactROSDisplay(firstNonEmpty(result.Stderr, result.Stdout), envValues)
		err = &execution.BoundaryError{Kind: "ros_command_error", Message: "RouterOS rejected the command: " + message}
	}
	return result, redactROSError(err, envValues)
}

func setROSOperation(config *sshclient.Config, action, command string, remoteWrite, localWrite, unknown bool) {
	// This command is provenance for result/audit metadata. The transport
	// receives its own unmodified command via RunCommandWithInput.
	config.ROSAction = redactROSOutput(action)
	config.Command = redactROSDisplay(command, ros.ReferencesContainerEnvs(command))
	if p := preparedFrom(config); p != nil {
		p.meta.Effects = execution.Effects{RemoteWrite: remoteWrite, LocalWrite: localWrite, Unknown: unknown}
		p.meta.Risk = execution.RiskRead
		if remoteWrite || unknown {
			p.meta.Risk = execution.RiskMutation
		}
		p.preview.LocalPath = config.LocalPath
	}
}

func newROSClient(config *sshclient.Config) (*sshclient.SSHClient, error) {
	if config.User == "" {
		config.User = "admin"
	}
	settings, err := LoadSettings()
	if err != nil {
		return nil, err
	}
	if err := materializeJumpChain(config, settings); err != nil {
		return nil, err
	}
	inheritJumpPassword(config)
	return sshclient.NewSSHClient(config)
}

func rosWorkflowIntent(config *sshclient.Config, spec *ros.WorkflowSpec) {
	config.LocalPath, config.RemotePath = spec.LocalPath, spec.RemotePath
	remoteWrite := spec.Type != ros.WorkflowFileDownload && spec.Type != ros.WorkflowFileList
	localWrite := spec.Type == ros.WorkflowFileDownload || spec.Type == ros.WorkflowExportDownload || spec.Type == ros.WorkflowBackupDownload
	setROSOperation(config, string(spec.Type), strings.Join(config.ROSTokens, " "), remoteWrite, localWrite, remoteWrite)
}

func finishROSFile(config *sshclient.Config, audit *auditRecorder, client *sshclient.SSHClient, action, local, remote string, start time.Time) error {
	outcome, operationErr := client.CopyFile(action, local, remote)
	operationErr = redactROSError(operationErr, false)
	result, err := fileOperationResult(config, outcome, start, operationErr)
	if err != nil {
		return err
	}
	result["schema_version"] = "roswire.write.v1"
	result["command"] = config.ROSAction
	result["status"] = "ok"
	if operationErr != nil {
		result["status"] = "error"
	}
	data := map[string]any{"local": local, "remote": remote, "bytes": int64(0)}
	if outcome != nil {
		data["bytes"] = outcome.BytesTransferred
	}
	result["data"] = data
	if audit != nil && operationErr == nil {
		audit.recordCommandResult(config, client.AuthMethodUsed(), sshclient.ExecResult{ExitCode: 0}, time.Since(start), "", nil)
	}
	if err := finishOperation(config, audit, result, operationErr); err != nil {
		return err
	}
	if !config.JSONOutput {
		return sshclient.RenderSFTPOutcome(outcome)
	}
	return nil
}

func copyROSFile(client *sshclient.SSHClient, config *sshclient.Config, action, local, remote string) (int64, error) {
	out, err := client.CopyFile(action, local, remote)
	if out == nil {
		return 0, err
	}
	if p := preparedFrom(config); p != nil {
		p.meta.Executed, p.meta.ChangeState = out.Executed, out.ChangeState
	}
	return out.BytesTransferred, err
}
