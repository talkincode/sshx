package dockerops

import (
	"encoding/json"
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

const containerFormat = `{{.Id}} {{.Image}} {{.State.Status}} {{with index .State "Health"}}{{.Status}}{{else}}none{{end}} {{if eq (index .Config.Labels "com.docker.compose.oneoff") "True"}}oneoff{{else}}service{{end}}`

func (o *operation) compose(arguments string) string {
	command := "cd " + quote(path.Dir(o.opts.ComposeFile)) + " && "
	if o.opts.ImageVariable != "" {
		command += "env " + quote(o.opts.ImageVariable+"="+o.image.Reference) + " "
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

func (o *operation) checkComposeImage() error {
	res, runErr := o.read(o.compose("config --format json " + quote(o.opts.Service)))
	if err := commandError(res, runErr, "resolve remote Compose service configuration"); err != nil {
		return err
	}
	var project struct {
		Services map[string]struct {
			Image    string `json:"image"`
			Platform string `json:"platform"`
		} `json:"services"`
	}
	// Unmarshalling errors can quote values from environment expansion. Keep
	// the complete config, including error snippets, out of user-facing output.
	if json.Unmarshal([]byte(res.Stdout), &project) != nil {
		return fmt.Errorf("remote Compose configuration is not valid JSON")
	}
	service, ok := project.Services[o.opts.Service]
	if !ok {
		return fmt.Errorf("remote Compose file has no service %s", o.opts.Service)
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
	for _, id := range ids {
		if !containerIDPattern.MatchString(id) {
			return nil, fmt.Errorf("remote Compose returned an invalid container ID")
		}
	}
	res, runErr = o.read("docker container inspect --format " + quote(containerFormat) + " " + strings.Join(ids, " "))
	if err := commandError(res, runErr, "inspect remote Compose service containers"); err != nil {
		return nil, err
	}
	containers := make([]Container, 0, len(ids))
	images := make(map[string]string)
	for line := range strings.SplitSeq(strings.TrimSpace(res.Stdout), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 5 || !containerIDPattern.MatchString(fields[0]) || !imageIDPattern.MatchString(fields[1]) {
			return nil, fmt.Errorf("remote Docker returned invalid container state")
		}
		if fields[4] == "oneoff" {
			continue
		}
		configID, found := images[fields[1]]
		if !found {
			var err error
			_, configID, err = o.inspectImage(fields[1])
			if err != nil {
				return nil, err
			}
			if configID == "" {
				return nil, fmt.Errorf("cannot identify Docker image used by remote container %s", fields[0])
			}
			images[fields[1]] = configID
		}
		containers = append(containers, Container{ID: fields[0], ImageID: configID, Status: fields[2], Health: fields[3]})
	}
	return containers, nil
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
