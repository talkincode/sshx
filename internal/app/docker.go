package app

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/talkincode/sshx/internal/dockerops"
	"github.com/talkincode/sshx/internal/execution"
	"github.com/talkincode/sshx/internal/sshclient"
	"github.com/talkincode/sshx/pkg/errutil"
)

func parseDockerArgs(config *sshclient.Config, args []string) {
	config.Mode = "docker"
	config.DockerCompress = "none"
	if len(args) == 0 {
		config.ArgumentError = "specify docker push, docker deploy, or docker verify"
		return
	}
	config.DockerAction = args[0]
	if config.DockerAction == "deploy" {
		config.DockerWait = time.Minute
	}
	for _, arg := range args[1:] {
		key, value, hasValue := strings.Cut(arg, "=")
		if hasValue && value == "" {
			switch key {
			case "--compose", "--service", "--image-var", "--audit-output":
				config.ArgumentError = fmt.Sprintf("%s requires a value", key)
				return
			}
		}
		switch {
		case applyLifecycleFlag(config, arg), applySudoKeyFlag(config, arg), applyBindFlag(config, arg), applyViaFlag(config, arg):
		case hasValue && (key == "-h" || key == "--host" || key == "--target"):
			config.Host = value
		case hasValue && (key == "-p" || key == "--port"):
			config.Port = value
		case hasValue && (key == "-u" || key == "--user"):
			config.User, config.UserSet = value, true
		case hasValue && (key == "-i" || key == "--key"):
			config.KeyPath = value
			config.UseKeyAuth = true
		case hasValue && key == "--ssh-password-key":
			config.SSHPasswordKey = value
		case arg == "--no-key", arg == "--password-only":
			config.UseKeyAuth = false
			config.KeyPath = ""
		case arg == "--key-auth":
			config.UseKeyAuth = true
		case arg == "--accept-unknown-host":
			config.AcceptUnknownHost = true
		case arg == "--insecure-hostkey":
			config.AllowInsecureHostKey = true
		case arg == "--strict-host-key":
			config.AllowInsecureHostKey = false
		case hasValue && key == "--known-hosts":
			config.KnownHostsPath = value
		case arg == "--dry-run":
			config.DryRun = true
		case arg == "--json":
			config.JSONOutput = true
		case arg == "--sudo":
			config.DockerUseSudo = true
		case hasValue && key == "--audit-output":
			config.AuditOutput = value
		case arg == "--no-audit":
			config.AuditEnabled = false
		case hasValue && key == "--timeout":
			duration, err := parseTimeout(value)
			if err != nil {
				config.ArgumentError = fmt.Sprintf("invalid --timeout: %v", err)
				return
			}
			config.Timeout = duration
		case hasValue && key == "--wait-timeout":
			duration, err := parseTimeout(value)
			if err != nil || duration < time.Second || duration%time.Second != 0 {
				config.ArgumentError = "--wait-timeout requires a positive whole number of seconds"
				return
			}
			config.DockerWait = duration
		case hasValue && key == "--compression":
			if config.DockerAction == "verify" {
				config.ArgumentError = "--compression is only supported by docker push and docker deploy"
				return
			}
			if value != "none" && value != "gzip" {
				config.ArgumentError = "--compression must be none or gzip"
				return
			}
			config.DockerCompress = value
		case hasValue && key == "--compose":
			config.DockerCompose = value
		case hasValue && key == "--service":
			config.DockerService = value
		case hasValue && key == "--image-var":
			config.DockerImageVar = value
		case hasValue && key == "--image-id":
			if value == "" {
				config.ArgumentError = "--image-id requires a sha256 digest"
				return
			}
			config.DockerImageID = value
		case !strings.HasPrefix(arg, "-") && config.DockerImage == "":
			config.DockerImage = arg
		default:
			if strings.HasPrefix(arg, "-") {
				config.ArgumentError = fmt.Sprintf("unknown Docker option %q", key)
			} else {
				config.ArgumentError = "specify exactly one Docker image"
			}
			return
		}
	}
}

func dockerAction(config *sshclient.Config) string {
	switch config.DockerAction {
	case "push":
		return "docker-push"
	case "deploy":
		return "docker-deploy"
	case "verify":
		return "docker-verify"
	default:
		return "docker"
	}
}

func dockerOptions(config *sshclient.Config) dockerops.Options {
	return dockerops.Options{
		UseSudo: config.DockerUseSudo, Compression: config.DockerCompress,
		ComposeFile: config.DockerCompose, Service: config.DockerService,
		ImageVariable: config.DockerImageVar, WaitTimeout: config.DockerWait,
	}
}

func validateDockerConfig(config *sshclient.Config) error {
	switch config.DockerAction {
	case "push":
		if config.DockerCompose != "" || config.DockerService != "" || config.DockerImageVar != "" || config.DockerWait != 0 {
			return fmt.Errorf("use docker deploy with Compose options")
		}
	case "deploy", "verify":
		if config.DockerCompose == "" || config.DockerService == "" {
			return fmt.Errorf("docker %s requires --compose=<absolute-remote-path> and --service=<name>", config.DockerAction)
		}
		if config.DockerAction == "verify" {
			if config.DockerImageID == "" {
				return fmt.Errorf("docker verify requires --image-id=<sha256 digest>")
			}
			if config.DockerWait != 0 {
				return fmt.Errorf("--wait-timeout is only supported by docker deploy")
			}
		}
	default:
		return fmt.Errorf("specify docker push, docker deploy, or docker verify")
	}
	if config.Timeout < 0 {
		return fmt.Errorf("invalid --timeout value")
	}
	if err := execution.ValidatePlanHash(config.DockerImageID); err != nil {
		return fmt.Errorf("--image-id must be sha256 followed by a 64-digit lowercase hexadecimal digest")
	}
	if err := dockerops.ValidateReference(config.DockerImage); err != nil {
		return err
	}
	return dockerops.ValidateOptions(dockerOptions(config))
}

type dockerOperation struct {
	Image       string             `json:"image"`
	ImageID     string             `json:"expected_image_id,omitempty"`
	ComposeFile string             `json:"compose_file,omitempty"`
	Service     string             `json:"service,omitempty"`
	ImageVar    string             `json:"image_var,omitempty"`
	WaitTimeout string             `json:"wait_timeout,omitempty"`
	Compression string             `json:"compression"`
	Platform    string             `json:"platform,omitempty"`
	Outcome     *dockerops.Outcome `json:"outcome,omitempty"`
}

func newDockerOperation(config *sshclient.Config) *dockerOperation {
	op := &dockerOperation{
		ImageID:     config.DockerImageID,
		ComposeFile: redactSensitiveText(config.DockerCompose), Service: redactSensitiveText(config.DockerService),
		ImageVar: config.DockerImageVar, Compression: config.DockerCompress,
	}
	// An invalid reference can be a registry URL containing user info.
	if dockerops.ValidateReference(config.DockerImage) == nil {
		op.Image = config.DockerImage
	}
	if execution.ValidatePlanHash(op.ImageID) != nil {
		op.ImageID = ""
	}
	if config.DockerWait > 0 {
		op.WaitTimeout = config.DockerWait.String()
	}
	return op
}

func fillDockerPlan(config *sshclient.Config, plan *execution.Plan) {
	plan.Inputs["image"] = config.DockerImage
	plan.Inputs["image_id"] = config.DockerImageID
	plan.Inputs["compression"] = config.DockerCompress
	plan.Inputs["compose_file"] = config.DockerCompose
	plan.Inputs["service"] = config.DockerService
	plan.Inputs["image_var"] = config.DockerImageVar
	plan.Inputs["wait_timeout_ns"] = strconv.FormatInt(int64(config.DockerWait), 10)
	if config.DockerImageID == "" {
		plan.Unresolved = append(plan.Unresolved, "Docker image tag is mutable; pass --image-id to bind its content")
	}
}

func HandleDocker(config *sshclient.Config, audit *auditRecorder) (err error) {
	start := time.Now()
	op := newDockerOperation(config)
	finish := func(auth sshclient.AuthMethod, phase string, operationErr error) error {
		return finishDocker(config, audit, op, start, auth, phase, operationErr)
	}
	image := dockerops.Image{Reference: config.DockerImage, ID: config.DockerImageID}
	if config.DockerAction != "verify" {
		localImage, prepareErr := dockerops.Prepare(config.Context, config.DockerImage)
		if prepareErr != nil {
			return finish(sshclient.AuthMethodUnknown, "inspect_local_image", prepareErr)
		}
		op.Platform = localImage.Platform
		if image.ID != "" && localImage.ID != image.ID {
			return finish(sshclient.AuthMethodUnknown, "inspect_local_image", &execution.BoundaryError{
				Kind: execution.ErrorKindPrecondition, Message: fmt.Sprintf("local %s resolves to %s, want %s", image.Reference, localImage.ID, image.ID),
			})
		}
		image = localImage
	}
	if config.DockerUseSudo && config.SudoKey != "" {
		config.SudoPasswordSource = func() (string, error) {
			return sshclient.GetSudoPassword(config.SudoKey)
		}
	}
	client, err := sshclient.NewSSHClient(config)
	if err != nil {
		return finish(sshclient.AuthMethodUnknown, "connect", err)
	}
	defer errutil.HandleCloseError(&err, client)
	connectErr := client.Connect()
	recordConnectedHops(config, client)
	if connectErr != nil {
		return finish(client.AuthMethodUsed(), "connect", connectErr)
	}

	options := dockerOptions(config)
	if config.DockerAction == "verify" {
		outcome, operationErr := dockerops.Verify(client, image, options)
		op.Outcome = &outcome
		return finish(client.AuthMethodUsed(), outcome.Stage, operationErr)
	}

	previous := time.Now()
	options.Progress = func(bytesSent int64) {
		if now := time.Now(); now.Sub(previous) >= time.Second {
			writeDiagnosticNote(noticeWriter(config), "sshx: Docker sent %d bytes\n", bytesSent)
			previous = now
		}
	}
	outcome, operationErr := dockerops.Execute(config.Context, client, image, options)
	op.Outcome = &outcome
	return finish(client.AuthMethodUsed(), outcome.Stage, operationErr)
}

func finishDocker(config *sshclient.Config, audit *auditRecorder, op *dockerOperation, start time.Time, auth sshclient.AuthMethod, phase string, operationErr error) error {
	completion := execution.CompletionNotStarted
	change := "unchanged"
	executed := new(bool)
	verified := false
	exitCode := -1
	kind := execution.Classify(operationErr)
	outcome := op.Outcome
	if outcome != nil && config.DockerAction == "verify" {
		completion = outcome.Completion
		switch {
		case outcome.ReadStarted || outcome.ReadExitObserved:
			*executed = true
		case outcome.ReadAttempted:
			executed = nil
		}
		verified = outcome.DeployVerified
	} else if outcome != nil {
		switch {
		case outcome.Attempted && outcome.Completion == execution.CompletionUnknown:
			completion, change, executed = execution.CompletionUnknown, "unknown", nil
		case outcome.Attempted && operationErr != nil:
			completion, change, *executed = execution.CompletionPartial, "unknown", true
		case outcome.Attempted:
			*executed = true
			if outcome.ImageLoaded || outcome.TagPublished {
				change = "changed"
			} else if outcome.DeployAttempted {
				change = "unknown"
			}
		}
		verified = outcome.ImageVerified && (op.ComposeFile == "" || outcome.DeployVerified)
	}
	verification := "not_performed"
	switch {
	case kind == "verification_failed":
		verification = "failed"
	case verified:
		verification = "passed"
	}
	if operationErr == nil {
		exitCode, completion = 0, execution.CompletionCompleted
	}
	if audit != nil {
		audit.event.Docker = op
		audit.event.AuthMethod = string(auth)
		if operationErr != nil {
			audit.recordFailure(config, auth, kind, operationErr)
		} else {
			audit.event.Outcome = auditStatus{Status: "success"}
		}
	}
	result := map[string]any{
		"action": dockerAction(config), "host": config.Host, "port": config.Port, "user": config.User,
		"auth_method": auth, "docker": op, "success": operationErr == nil,
		"phase": phase, "completion": completion, "exit_code": exitCode, "duration_ms": time.Since(start).Milliseconds(),
		"executed": executed, "change_state": change, "verified": verified, "verification": verification,
	}
	if operationErr != nil {
		result["error_kind"], result["error"] = kind, redactError(operationErr)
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
	if operationErr != nil {
		return fmt.Errorf("failed to %s Docker image at %s (completion %s): %s", config.DockerAction, phase, completion, redactError(operationErr))
	}
	if config.DockerAction == "verify" {
		fmt.Printf("Verified %s on %s (container image %s, %s)\n", op.Service, config.Host, outcome.ImageID, outcome.Health)
		if outcome.ComposeImage == "" {
			fmt.Printf("Default Compose image: %s\n", outcome.ComposeImageStatus)
		} else {
			fmt.Printf("Default Compose image: %s (%s)\n", outcome.ComposeImage, outcome.ComposeImageStatus)
		}
	} else if op.Service == "" {
		fmt.Printf("Verified %s on %s (%d bytes sent)\n", op.Image, config.Host, outcome.BytesSent)
	} else {
		fmt.Printf("Deployed %s to %s on %s (%d bytes sent, %s)\n", op.Image, op.Service, config.Host, outcome.BytesSent, outcome.Health)
	}
	return nil
}
