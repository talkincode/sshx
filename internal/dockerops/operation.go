package dockerops

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/talkincode/sshx/internal/execution"
	"github.com/talkincode/sshx/internal/sshclient"
)

// Remote is the subset of SSH operations needed by the Docker workflow.
type Remote interface {
	RunCommandWithInput(command string, stdin []byte) (sshclient.ExecResult, error)
	RunSudoCommandWithInput(command string, stdin []byte) (sshclient.ExecResult, error)
	RunCommandStream(command string, stdin io.ReadCloser, useSudo bool) (sshclient.ExecResult, error)
}

type Outcome struct {
	Stage                string           `json:"stage"`
	Completion           string           `json:"completion"`
	ImageID              string           `json:"image_id"`
	RemotePlatform       string           `json:"remote_platform,omitempty"`
	BytesSent            int64            `json:"bytes_sent"`
	Skipped              bool             `json:"transfer_skipped"`
	Attempted            bool             `json:"mutation_attempted"`
	ImageLoaded          bool             `json:"image_loaded"`
	ImageVerified        bool             `json:"image_verified"`
	TagPublished         bool             `json:"tag_published"`
	DeployAttempted      bool             `json:"deploy_attempted"`
	DeployVerified       bool             `json:"deploy_verified"`
	PreviousImageID      string           `json:"previous_image_id,omitempty"`
	Health               string           `json:"health,omitempty"`
	RemoteExitCode       *int             `json:"remote_exit_code,omitempty"`
	Timings              map[string]int64 `json:"timings_ms"`
	Containers           []Container      `json:"containers,omitempty"`
	RuntimeImageStatus   string           `json:"runtime_image_status,omitempty"`
	ComposeImageStatus   string           `json:"compose_image_status,omitempty"`
	ComposeImage         string           `json:"compose_image,omitempty"`
	ComposeErrorKind     string           `json:"compose_error_kind,omitempty"`
	ApplicationReadiness string           `json:"application_readiness,omitempty"`
	ReadAttempted        bool             `json:"-"`
	ReadStarted          bool             `json:"-"`
	ReadExitObserved     bool             `json:"-"`
}

type operation struct {
	remote          Remote
	image           Image
	opts            Options
	outcome         *Outcome
	classicStore    bool
	manifestConfigs map[blobDescriptor]string
}

// Execute imports an image into the Docker daemon selected by the remote CLI.
// Deployment runs only after the requested tag has been read back and verified.
func Execute(ctx context.Context, remote Remote, image Image, opts Options) (out Outcome, err error) {
	out = Outcome{Stage: "preflight", Completion: "failed", ImageID: image.ID, Timings: make(map[string]int64)}
	defer func() {
		var exit *RemoteExitError
		if errors.As(err, &exit) {
			out.RemoteExitCode = &exit.Code
		}
	}()
	if err := ValidateReference(image.Reference); err != nil {
		return out, err
	}
	if err := ValidateOptions(opts); err != nil {
		return out, err
	}
	if !imageIDPattern.MatchString(image.SourceID) || !imageIDPattern.MatchString(image.ID) {
		return out, fmt.Errorf("invalid prepared Docker image identity")
	}
	o := operation{remote: remote, image: image, opts: opts, outcome: &out}
	if err := o.runStage("preflight", o.preflight); err != nil {
		return out, err
	}
	var tagged bool
	if err := o.runStage("inspect", func() error {
		var lookupErr error
		tagged, lookupErr = o.checkTag()
		return lookupErr
	}); err != nil {
		return out, err
	}
	if tagged {
		out.Skipped, out.ImageVerified = true, true
	} else if err := o.importAndTag(ctx); err != nil {
		return out, err
	}
	if opts.ComposeFile != "" {
		if err := o.runStage("deploy", o.deploy); err != nil {
			return out, err
		}
		if err := o.runStage("verify", o.verifyDeployment); err != nil {
			return out, err
		}
	}
	out.Stage, out.Completion = "complete", "completed"
	return out, nil
}

func (o *operation) runStage(stage string, run func() error) error {
	o.outcome.Stage = stage
	started := time.Now()
	err := run()
	o.outcome.Timings[stage] = time.Since(started).Milliseconds()
	return err
}

func (o *operation) read(command string) (sshclient.ExecResult, error) {
	var result sshclient.ExecResult
	var err error
	if o.opts.UseSudo {
		result, err = o.remote.RunSudoCommandWithInput("sudo sh -c "+quote(command), nil)
	} else {
		result, err = o.remote.RunCommandWithInput(command, nil)
	}
	o.outcome.ReadAttempted = o.outcome.ReadAttempted || result.StartAttempted || result.Started || result.ExitObserved
	o.outcome.ReadStarted = o.outcome.ReadStarted || result.Started
	o.outcome.ReadExitObserved = o.outcome.ReadExitObserved || result.ExitObserved
	return result, err
}

func (o *operation) noteMutation(result sshclient.ExecResult) {
	o.outcome.Attempted = o.outcome.Attempted || result.StartAttempted || result.Started
	if (result.StartAttempted || result.Started) && !result.ExitObserved {
		o.outcome.Completion = "unknown"
	}
}

func (o *operation) preflight() error {
	res, runErr := o.read(`test "$(uname -s)" = Linux && docker version --format '{{.Server.Os}}/{{.Server.Arch}}'`)
	if err := commandError(res, runErr, "check remote Docker daemon on Linux"); err != nil {
		return err
	}
	os, arch, ok := strings.Cut(strings.TrimSpace(res.Stdout), "/")
	if !ok {
		return dockerError(execution.ErrorKindProtocol, "remote Docker daemon did not report its platform")
	}
	platform, err := platformOf(os, arch, "")
	if err != nil {
		return err
	}
	o.outcome.RemotePlatform = platform
	if platform != o.image.Platform {
		return dockerError(execution.ErrorKindPrecondition, "local image platform %s differs from remote Docker platform %s", o.image.Platform, platform)
	}
	if o.opts.ComposeFile != "" {
		return o.preflightCompose()
	}
	return nil
}

func (o *operation) checkTag() (bool, error) {
	_, existing, err := o.inspectImage(o.image.Reference)
	if err != nil || existing == "" {
		return false, err
	}
	if existing != o.image.ID {
		return false, dockerError(execution.ErrorKindPrecondition, "remote tag %s already refers to another image (%s); use a new version tag", o.image.Reference, existing)
	}
	return true, nil
}

func (o *operation) inspectImage(reference string) (string, string, error) {
	res, runErr := o.read("docker image inspect --format " + quote(imageFormat) + " " + quote(reference))
	if runErr == nil && res.ExitCode != 0 && missingImage(res.Stderr) {
		return "", "", nil
	}
	if err := commandError(res, runErr, "inspect remote Docker image "+reference); err != nil {
		return "", "", err
	}
	image, err := parseImageInspect([]byte(res.Stdout))
	if err != nil || (imageIDPattern.MatchString(reference) && image.ID != reference) {
		return "", "", dockerError(execution.ErrorKindProtocol, "remote Docker returned an invalid image identity for %s", reference)
	}
	if image.Descriptor == nil {
		if !o.classicStore {
			status, statusErr := o.read("docker info --format " + quote(driverStatusFormat))
			if commandErr := commandError(status, statusErr, "identify remote Docker image store"); commandErr != nil {
				return "", "", commandErr
			}
			if storeErr := requireClassicStore([]byte(status.Stdout)); storeErr != nil {
				return "", "", storeErr
			}
			o.classicStore = true
		}
		return image.ID, image.ID, nil
	}
	if image.Descriptor.isIndex() {
		return "", "", dockerError(execution.ErrorKindPrecondition, "remote image %s is an image index, not a single-image manifest", reference)
	}
	configID, err := o.remoteManifestConfig(image.ID, image.Descriptor.blobDescriptor)
	if err != nil {
		return "", "", err
	}
	if err := image.Descriptor.checkConfigHint(configID); err != nil {
		return "", "", dockerError(execution.ErrorKindProtocol, "cannot prove config ID for remote Docker manifest %s: %v", image.ID, err)
	}
	return image.ID, configID, nil
}

func (o *operation) remoteManifestConfig(exportID string, descriptor blobDescriptor) (string, error) {
	if !imageIDPattern.MatchString(exportID) || !descriptor.validManifest() {
		return "", dockerError(execution.ErrorKindProtocol, "remote Docker did not provide a supported single-image manifest descriptor")
	}
	if descriptor == o.image.manifest {
		return o.image.ID, nil // Same hashed manifest already proved by Prepare.
	}
	if cached, ok := o.manifestConfigs[descriptor]; ok {
		return cached, nil
	}
	// tar sends only the selected blob back, without extracting anything to
	// disk. Its exit is not proof of docker save's exit, but the complete blob's
	// size and SHA-256 independently prove the mapping we need.
	res, runErr := o.read("docker image save " + quote(exportID) + " | tar -xOf - " + quote(descriptor.blobPath()))
	if err := commandError(res, runErr, "read remote Docker manifest (requires tar)"); err != nil {
		return "", err
	}
	configID, err := manifestConfigID([]byte(res.Stdout), descriptor)
	if err != nil {
		return "", dockerError(execution.ErrorKindProtocol, "cannot prove config ID for remote Docker manifest %s: %v", descriptor.Digest, err)
	}
	if o.manifestConfigs == nil {
		o.manifestConfigs = make(map[blobDescriptor]string)
	}
	o.manifestConfigs[descriptor] = configID
	return configID, nil
}

func missingImage(stderr string) bool {
	text := strings.ToLower(stderr)
	return strings.Contains(text, "no such image:") || strings.Contains(text, "no such object:")
}

func (o *operation) availableImage(importedID string) (string, error) {
	candidates := []string{o.image.SourceID, o.image.ID, importedID}
	for i, candidate := range candidates {
		if candidate == "" || slices.Contains(candidates[:i], candidate) {
			continue
		}
		runtimeID, configID, err := o.inspectImage(candidate)
		if err != nil {
			return "", err
		}
		if configID == o.image.ID {
			return runtimeID, nil
		}
	}
	return "", nil
}

func (o *operation) importAndTag(ctx context.Context) error {
	var runtimeID string
	if err := o.runStage("load", func() error {
		var err error
		runtimeID, err = o.availableImage("")
		if err != nil {
			return err
		}
		if runtimeID != "" {
			o.outcome.Skipped = true
			return nil
		}
		importedID, streamErr := o.streamImage(ctx)
		if streamErr != nil {
			return streamErr
		}
		runtimeID, err = o.availableImage(importedID)
		if err != nil {
			return err
		}
		if runtimeID == "" {
			return dockerError("verification_failed", "loaded Docker image did not match expected image %s", o.image.ID)
		}
		o.outcome.ImageLoaded = true
		return nil
	}); err != nil {
		return err
	}
	return o.runStage("tag", func() error { return o.tagImage(runtimeID) })
}

func commandError(res sshclient.ExecResult, err error, action string) error {
	if err != nil {
		return fmt.Errorf("%s: %w", action, err)
	}
	if res.ExitCode != 0 {
		return &RemoteExitError{Action: action, Code: res.ExitCode}
	}
	if res.StdoutTruncated {
		return dockerError(execution.ErrorKindProtocol, "%s: remote output exceeded the capture limit", action)
	}
	return nil
}

// RemoteExitError carries the status of a Docker command whose exit was observed.
type RemoteExitError struct {
	Action string
	Code   int
}

func (e *RemoteExitError) Error() string {
	return fmt.Sprintf("%s: remote exit status %d", e.Action, e.Code)
}
func (e *RemoteExitError) ErrorKind() string { return execution.ErrorKindRemoteExit }

func dockerError(kind, format string, args ...any) error {
	return &execution.BoundaryError{Kind: kind, Message: fmt.Sprintf(format, args...)}
}
