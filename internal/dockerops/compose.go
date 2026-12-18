package dockerops

import (
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/talkincode/sshx/internal/execution"
)

type Container struct {
	ID      string `json:"id"`
	ImageID string `json:"image_id"`
	Status  string `json:"status"`
	Health  string `json:"health"`
}

var containerIDPattern = regexp.MustCompile(`^[a-f0-9]{12,64}$`)
var errInvalidComposeConfig = errors.New("remote Compose configuration is not valid JSON")
var errNoComposeService = errors.New("remote Compose file has no service")

const containerFormat = `{{.Id}} {{.Image}} {{.State.Status}} {{with index .State "Health"}}{{.Status}}{{else}}none{{end}} {{if eq (index .Config.Labels "com.docker.compose.oneoff") "True"}}oneoff{{else}}service{{end}} {{with index . "ImageManifestDescriptor"}}{{index . "digest"}} {{index . "mediaType"}} {{index . "size"}}{{else}}- - -{{end}}`

func (o *operation) compose(arguments string) string {
	return o.composeWithImage(arguments, o.opts.ImageVariable)
}

func (o *operation) composeWithImage(arguments, imageVariable string) string {
	command := "cd " + quote(path.Dir(o.opts.ComposeFile)) + " && "
	if imageVariable != "" {
		command += "env " + quote(imageVariable+"="+o.image.Reference) + " "
	}
	return command + "docker compose --file " + quote(o.opts.ComposeFile) + " " + arguments
}

func (o *operation) preflightCompose() error {
	if err := o.checkComposeImage(); err != nil {
		return err
	}
	res, runErr := o.read(o.compose("up --help"))
	if err := commandError(res, runErr, "check remote Docker Compose options"); err != nil {
		return err
	}
	for _, option := range []string{"--no-build", "--no-deps", "--pull", "--wait", "--wait-timeout"} {
		if !strings.Contains(res.Stdout, option) {
			return dockerError(execution.ErrorKindPrecondition, "remote Docker Compose does not support %s", option)
		}
	}
	containers, err := o.serviceContainers()
	if err != nil {
		return err
	}
	if len(containers) > 0 {
		previous := containers[0].ImageID
		for _, container := range containers[1:] {
			if container.ImageID != previous {
				previous = ""
				break
			}
		}
		o.outcome.PreviousImageID = previous
	}
	return nil
}

type composeService struct {
	Image    string `json:"image"`
	Platform string `json:"platform"`
}

func (o *operation) resolveComposeService(imageVariable string) (composeService, error) {
	res, runErr := o.read(o.composeWithImage("config --format json "+quote(o.opts.Service), imageVariable))
	if err := commandError(res, runErr, "resolve remote Compose service configuration"); err != nil {
		return composeService{}, err
	}
	var project struct {
		Services map[string]composeService `json:"services"`
	}
	// Unmarshalling errors can quote values from environment expansion. Keep
	// the complete config, including error snippets, out of user-facing output.
	if json.Unmarshal([]byte(res.Stdout), &project) != nil {
		return composeService{}, errInvalidComposeConfig
	}
	service, ok := project.Services[o.opts.Service]
	if !ok {
		return composeService{}, fmt.Errorf("%w %s", errNoComposeService, o.opts.Service)
	}
	return service, nil
}

func (o *operation) checkComposeImage() error {
	service, err := o.resolveComposeService(o.opts.ImageVariable)
	if err != nil {
		return err
	}
	if ValidateReference(service.Image) != nil || normalizedReference(service.Image) != normalizedReference(o.image.Reference) {
		return dockerError(execution.ErrorKindPrecondition, "remote Compose service %s must resolve to image %s", o.opts.Service, o.image.Reference)
	}
	if service.Platform != "" {
		parts := strings.SplitN(service.Platform, "/", 3)
		if len(parts) < 2 {
			return fmt.Errorf("remote Compose service %s has an invalid platform", o.opts.Service)
		}
		variant := ""
		if len(parts) > 2 {
			variant = parts[2]
		}
		platform, err := platformOf(parts[0], parts[1], variant)
		if err != nil || platform != o.image.Platform {
			return fmt.Errorf("remote Compose service %s requires a platform different from %s", o.opts.Service, o.image.Platform)
		}
	}
	return nil
}

func (o *operation) deploy() error {
	if err := o.checkComposeImage(); err != nil {
		return err
	}
	verified, err := o.checkTag()
	if err != nil {
		return err
	}
	if !verified {
		return dockerError(execution.ErrorKindPrecondition, "remote image tag %s disappeared before deployment", o.image.Reference)
	}
	wait := o.opts.WaitTimeout
	if wait == 0 {
		wait = 60 * time.Second
	}
	seconds := wait / time.Second
	if wait%time.Second != 0 {
		seconds++
	}
	command := o.compose("up -d --no-deps --no-build --pull never --wait --wait-timeout " +
		strconv.FormatInt(int64(seconds), 10) + " " + quote(o.opts.Service))
	res, runErr := o.read(command)
	o.noteMutation(res)
	o.outcome.DeployAttempted = res.StartAttempted || res.Started
	if err := commandError(res, runErr, "start remote Compose service "+o.opts.Service); err != nil {
		if res.ExitObserved {
			if containers, inspectErr := o.serviceContainers(); inspectErr == nil {
				o.outcome.Containers = containers
				o.outcome.Health = serviceHealth(containers)
			}
		}
		return err
	}
	return nil
}

func (o *operation) verifyDeployment() error {
	containers, err := o.serviceContainers()
	if err != nil {
		return err
	}
	o.outcome.Containers = containers
	o.outcome.Health = serviceHealth(containers)
	for _, container := range containers {
		if container.ImageID != o.image.ID {
			return dockerError("verification_failed", "remote Compose container %s is using image %s, expected %s", container.ID, container.ImageID, o.image.ID)
		}
	}
	if o.outcome.Health != "healthy" && o.outcome.Health != "running" {
		return dockerError("verification_failed", "remote Compose service %s is %s", o.opts.Service, o.outcome.Health)
	}
	o.outcome.DeployVerified = true
	return nil
}

func (o *operation) serviceContainers() ([]Container, error) {
	res, runErr := o.read(o.compose("ps --all --quiet " + quote(o.opts.Service)))
	if err := commandError(res, runErr, "list remote Compose service containers"); err != nil {
		return nil, err
	}
	ids := strings.Fields(res.Stdout)
	if len(ids) == 0 {
		return nil, nil
	}
	pending := make(map[string]bool, len(ids))
	for _, id := range ids {
		if !containerIDPattern.MatchString(id) {
			return nil, fmt.Errorf("remote Compose returned an invalid container ID")
		}
		if pending[id] {
			return nil, dockerError(execution.ErrorKindProtocol, "remote Compose listed a container more than once")
		}
		pending[id] = true
	}
	res, runErr = o.read("docker container inspect --format " + quote(containerFormat) + " " + strings.Join(ids, " "))
	if err := commandError(res, runErr, "inspect remote Compose service containers"); err != nil {
		return nil, err
	}
	containers := make([]Container, 0, len(ids))
	images := make(map[string]string)
	for line := range strings.SplitSeq(strings.TrimSpace(res.Stdout), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 8 || !containerIDPattern.MatchString(fields[0]) || !imageIDPattern.MatchString(fields[1]) {
			return containers, fmt.Errorf("remote Docker returned invalid container state")
		}
		if !takeContainerID(pending, fields[0]) {
			return containers, dockerError(execution.ErrorKindProtocol, "remote Docker inspection did not identify the requested containers")
		}
		if !recognizedContainerState(fields[2], fields[3], fields[4]) {
			return containers, dockerError(execution.ErrorKindProtocol, "remote Docker returned unrecognized container state")
		}
		if fields[4] == "oneoff" {
			continue
		}
		var configID string
		if fields[5] != "-" || fields[6] != "-" || fields[7] != "-" {
			// The container's immutable .Image can name an index. Verify the
			// exact platform manifest recorded by Docker, not today's default
			// platform resolution of that index or of the mutable tag.
			size, err := strconv.ParseInt(fields[7], 10, 64)
			if err != nil {
				return containers, dockerError(execution.ErrorKindProtocol, "remote Docker returned an invalid container image manifest descriptor")
			}
			configID, err = o.remoteManifestConfig(fields[1], blobDescriptor{Digest: fields[5], MediaType: fields[6], Size: size})
			if err != nil {
				return containers, err
			}
		} else if cached, found := images[fields[1]]; found {
			configID = cached
		} else {
			var err error
			_, configID, err = o.inspectImage(fields[1])
			if err != nil {
				return containers, err
			}
			if configID == "" {
				return containers, fmt.Errorf("cannot identify Docker image used by remote container %s", fields[0])
			}
			images[fields[1]] = configID
		}
		containers = append(containers, Container{ID: fields[0], ImageID: configID, Status: fields[2], Health: fields[3]})
	}
	if len(pending) != 0 {
		return containers, dockerError(execution.ErrorKindProtocol, "remote Docker returned incomplete container state")
	}
	return containers, nil
}

// Compose can return shortened IDs. Match each inspected ID exactly once,
// irrespective of row order, without scanning the entire list per container.
func takeContainerID(pending map[string]bool, observed string) bool {
	match := ""
	for n := 12; n <= len(observed); n++ {
		if pending[observed[:n]] {
			if match != "" {
				return false
			}
			match = observed[:n]
		}
	}
	if match == "" {
		return false
	}
	delete(pending, match)
	return true
}

func recognizedContainerState(status, health, role string) bool {
	switch status {
	case "created", "restarting", "running", "removing", "paused", "exited", "dead":
	default:
		return false
	}
	switch health {
	case "none", "healthy", "unhealthy", "starting":
	default:
		return false
	}
	return role == "oneoff" || role == "service"
}

func serviceHealth(containers []Container) string {
	if len(containers) == 0 {
		return "missing"
	}
	withoutCheck := false
	for _, container := range containers {
		if container.Status != "running" {
			return container.Status
		}
		switch container.Health {
		case "healthy":
		case "none":
			withoutCheck = true
		default:
			return container.Health
		}
	}
	if withoutCheck {
		return "running"
	}
	return "healthy"
}
