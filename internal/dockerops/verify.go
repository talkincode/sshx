package dockerops

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/talkincode/sshx/internal/execution"
)

// Verify observes the selected Compose service using only the remote Docker CLI.
// Container state determines success. The image reference for a subsequent
// ordinary Compose invocation is a separate observation and may be unresolved.
func Verify(remote Remote, image Image, opts Options) (Outcome, error) {
	out := Outcome{
		Stage: "verify", Completion: execution.CompletionNotStarted, ImageID: image.ID,
		RuntimeImageStatus: "unknown", ComposeImageStatus: "unknown", Health: "unknown",
		ApplicationReadiness: "not_probed",
		Timings:              make(map[string]int64),
	}
	if err := ValidateReference(image.Reference); err != nil {
		return out, err
	}
	if !imageIDPattern.MatchString(image.ID) {
		return out, fmt.Errorf("verify requires an expected Docker image config ID")
	}
	if opts.ComposeFile == "" {
		return out, fmt.Errorf("verify requires a Compose file and service")
	}
	if err := ValidateOptions(opts); err != nil {
		return out, err
	}
	o := operation{remote: remote, image: image, opts: opts, outcome: &out}
	runtimeErr := o.runStage("verify", o.checkRuntime)
	started := time.Now()
	o.observeComposeImage()
	out.Timings["compose_config"] = time.Since(started).Milliseconds()
	if runtimeErr != nil {
		var exit *RemoteExitError
		if errors.As(runtimeErr, &exit) {
			out.RemoteExitCode = &exit.Code
			out.Completion = execution.CompletionCompleted
		} else if out.Completion == execution.CompletionNotStarted && out.ReadAttempted {
			out.Completion = execution.CompletionUnknown
		}
		return out, runtimeErr
	}
	out.Stage = "complete"
	return out, nil
}

func (o *operation) checkRuntime() error {
	out := o.outcome
	containers, err := o.serviceContainers()
	out.Containers = containers
	if err != nil {
		return err
	}
	out.Completion = execution.CompletionCompleted
	out.RuntimeImageStatus = runtimeImageStatus(containers, o.image.ID)
	out.ImageVerified = out.RuntimeImageStatus == "match"
	out.Health = serviceHealth(containers)
	if !out.ImageVerified {
		return dockerError("verification_failed", "remote Compose service %s image status is %s", o.opts.Service, out.RuntimeImageStatus)
	}
	if out.Health != "healthy" && out.Health != "running" {
		return dockerError("verification_failed", "remote Compose service %s is %s", o.opts.Service, out.Health)
	}
	out.DeployVerified = true
	return nil
}

func runtimeImageStatus(containers []Container, expected string) string {
	if len(containers) == 0 {
		return "missing"
	}
	first := containers[0].ImageID
	for _, container := range containers[1:] {
		if container.ImageID != first {
			return "mixed"
		}
	}
	if first == expected {
		return "match"
	}
	return "mismatch"
}

func (o *operation) observeComposeImage() {
	service, err := o.resolveComposeService("")
	out := o.outcome
	if err != nil {
		out.ComposeErrorKind = execution.Classify(err)
		var exit *RemoteExitError
		switch {
		case errors.As(err, &exit):
			out.ComposeImageStatus = "unresolved"
		case errors.Is(err, errNoComposeService):
			out.ComposeImageStatus = "unresolved"
			out.ComposeErrorKind = execution.ErrorKindPrecondition
		case errors.Is(err, errInvalidComposeConfig):
			out.ComposeErrorKind = execution.ErrorKindProtocol
		}
		return
	}
	if !validObservedImageReference(service.Image) {
		out.ComposeImageStatus = "unresolved"
		return
	}
	out.ComposeImage = service.Image
	out.ComposeImageStatus = "mismatch"
	if ValidateReference(service.Image) == nil && normalizedReference(service.Image) == normalizedReference(o.image.Reference) {
		out.ComposeImageStatus = "match"
	}
}

// Compose may select untagged, latest, or digest-pinned images. Verify can
// report those references even though they are not valid sshx deploy inputs.
func validObservedImageReference(ref string) bool {
	nameAndTag, digest, pinned := strings.Cut(ref, "@")
	if pinned && !imageIDPattern.MatchString(digest) {
		return false
	}
	if name, tag, ok := splitReference(nameAndTag); ok {
		return validRepository(name) && tagPattern.MatchString(tag)
	}
	return validRepository(nameAndTag)
}
