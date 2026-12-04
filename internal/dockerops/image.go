package dockerops

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os/exec"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/talkincode/sshx/internal/execution"
)

// Image binds a tagged local reference to the single-platform content that will be exported.
type Image struct {
	Reference string `json:"reference"`
	ID        string `json:"image_id"`
	Platform  string `json:"platform"`
	SourceID  string `json:"source_id"`
}

const imageFormat = `{{json .Id}}{{with index . "Descriptor"}}{{with index . "annotations"}}{{with index . "config.digest"}} {{json .}}{{end}}{{end}}{{end}}`
const sourceFormat = `{{json .Os}} {{json .Architecture}} {{with index . "Variant"}}{{json .}}{{else}}""{{end}} {{with index . "Descriptor"}}{{json (index . "mediaType")}}{{else}}""{{end}} ` + imageFormat

var (
	imageIDPattern  = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
	tagPattern      = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)
	repositoryPart  = regexp.MustCompile(`^[a-z0-9]+(([._]|__|-+)[a-z0-9]+)*$`)
	registryPattern = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?)*$`)
	servicePattern  = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]*$`)
	imageVarPattern = regexp.MustCompile(`^(IMAGE|[A-Z][A-Z0-9_]*_IMAGE)$`)
)

// ValidateReference checks an explicit Docker repository and version tag.
func ValidateReference(ref string) error {
	name, tag, ok := splitReference(ref)
	if !ok || !tagPattern.MatchString(tag) || strings.EqualFold(tag, "latest") || !validRepository(name) {
		return fmt.Errorf("specify a Docker image as repository:version (for example, myapp:v1.2.3)")
	}
	return nil
}

func splitReference(ref string) (name, tag string, ok bool) {
	separator := strings.LastIndexByte(ref, ':')
	if separator <= strings.LastIndexByte(ref, '/') || separator < 1 || strings.Contains(ref, "@") {
		return "", "", false
	}
	return ref[:separator], ref[separator+1:], true
}

func validRepository(name string) bool {
	if len(name) > 255 {
		return false
	}
	parts := strings.Split(name, "/")
	if len(parts) > 1 && isRegistry(parts[0]) {
		if !validRegistry(parts[0]) {
			return false
		}
		parts = parts[1:]
	}
	for _, part := range parts {
		if !repositoryPart.MatchString(part) {
			return false
		}
	}
	return true
}

func isRegistry(first string) bool {
	return first == "localhost" || strings.ContainsAny(first, ".:") || first != strings.ToLower(first)
}

func validRegistry(registry string) bool {
	host, port := registry, ""
	if strings.HasPrefix(registry, "[") {
		end := strings.IndexByte(registry, ']')
		if end < 0 {
			return false
		}
		address, err := netip.ParseAddr(registry[1:end])
		if err != nil || !address.Is6() || address.Zone() != "" {
			return false
		}
		if end == len(registry)-1 {
			return true
		}
		if registry[end+1] != ':' {
			return false
		}
		return validPort(registry[end+2:])
	}
	if name, value, present := strings.Cut(registry, ":"); present {
		host, port = name, value
		if !validPort(port) {
			return false
		}
	}
	return registryPattern.MatchString(host)
}

func validPort(port string) bool {
	value, err := strconv.ParseUint(port, 10, 16)
	return err == nil && value > 0
}

func normalizedReference(ref string) string {
	name, tag, _ := splitReference(ref)
	registry := "docker.io"
	if first, rest, found := strings.Cut(name, "/"); found && isRegistry(first) {
		registry, name = strings.ToLower(first), rest
	}
	if registry == "index.docker.io" {
		registry = "docker.io"
	}
	if registry == "docker.io" && !strings.Contains(name, "/") {
		name = "library/" + name
	}
	return registry + "/" + name + ":" + tag
}

// Options controls image transport and, when ComposeFile is supplied, service deployment.
type Options struct {
	UseSudo       bool
	Compression   string
	ComposeFile   string
	Service       string
	ImageVariable string
	WaitTimeout   time.Duration
	Progress      func(bytesSent int64)
}

// ValidateOptions checks the static arguments before the Docker daemons are contacted.
func ValidateOptions(opts Options) error {
	switch opts.Compression {
	case "", "none", "gzip":
	default:
		return fmt.Errorf("compression must be none or gzip")
	}
	if opts.WaitTimeout < 0 {
		return fmt.Errorf("wait timeout must be positive")
	}
	if opts.ComposeFile == "" && opts.Service == "" && opts.ImageVariable == "" {
		return nil
	}
	if !path.IsAbs(opts.ComposeFile) || path.Clean(opts.ComposeFile) == "/" || strings.IndexFunc(opts.ComposeFile, unicode.IsControl) >= 0 {
		return fmt.Errorf("specify an absolute remote Compose file path")
	}
	if !servicePattern.MatchString(opts.Service) {
		return fmt.Errorf("specify a valid Compose service name")
	}
	if opts.ImageVariable != "" && (!imageVarPattern.MatchString(opts.ImageVariable) || strings.HasPrefix(opts.ImageVariable, "COMPOSE_") || strings.HasPrefix(opts.ImageVariable, "DOCKER_")) {
		return fmt.Errorf("use IMAGE or an application-specific Compose variable ending in _IMAGE")
	}
	return nil
}

// Prepare resolves the tagged image in the active local Docker context.
func Prepare(ctx context.Context, ref string) (Image, error) {
	if err := ValidateReference(ref); err != nil {
		return Image{}, err
	}
	output, err := exec.CommandContext(ctx, "docker", "image", "inspect", "--format", sourceFormat, ref).Output() // #nosec G204 -- fixed executable and subcommand with one validated Docker reference argument.
	if err != nil {
		if ctx.Err() != nil {
			return Image{}, fmt.Errorf("inspect local Docker image %s: %w", ref, ctx.Err())
		}
		return Image{}, dockerError(execution.ErrorKindLocalIO, "inspect local Docker image %s: %v", ref, err)
	}
	values, err := decodeImageFields(string(output))
	if err != nil || (len(values) != 5 && len(values) != 6) {
		return Image{}, dockerError(execution.ErrorKindLocalIO, "local Docker image %s did not resolve to one inspectable image", ref)
	}
	switch values[3] {
	case "application/vnd.oci.image.index.v1+json", "application/vnd.docker.distribution.manifest.list.v2+json":
		return Image{}, dockerError(execution.ErrorKindPrecondition, "local image %s is an image index; provide a single-platform build", ref)
	}
	platform, err := platformOf(values[0], values[1], values[2])
	if err != nil {
		return Image{}, err
	}
	sourceID, configID, err := identities(values[4:])
	if err != nil {
		return Image{}, err
	}
	return Image{Reference: ref, ID: configID, Platform: platform, SourceID: sourceID}, nil
}

func decodeImageFields(output string) ([]string, error) {
	fields := strings.Fields(output)
	values := make([]string, len(fields))
	for index, field := range fields {
		if err := json.Unmarshal([]byte(field), &values[index]); err != nil {
			return nil, err
		}
	}
	return values, nil
}

// Classic image stores report the config digest as Id. Containerd-backed stores
// can report the manifest digest and expose the config digest on the descriptor.
func identities(values []string) (runtimeID, configID string, err error) {
	if len(values) != 1 && len(values) != 2 {
		return "", "", fmt.Errorf("invalid image identity from Docker")
	}
	runtimeID, configID = values[0], values[len(values)-1]
	if !imageIDPattern.MatchString(runtimeID) || !imageIDPattern.MatchString(configID) {
		return "", "", fmt.Errorf("invalid image identity from Docker")
	}
	return runtimeID, configID, nil
}

func platformOf(os, arch, variant string) (string, error) {
	switch arch {
	case "aarch64":
		arch = "arm64"
	case "x86_64", "x86-64":
		arch = "amd64"
	}
	if os != "linux" || (arch != "amd64" && arch != "arm64") {
		return "", dockerError(execution.ErrorKindPrecondition, "supported Docker platforms are linux/amd64 and linux/arm64, received %s/%s", os, arch)
	}
	defaultVariant := (arch == "arm64" && (variant == "v8" || variant == "8")) || (arch == "amd64" && variant == "v1")
	if variant != "" && !defaultVariant {
		return "", dockerError(execution.ErrorKindPrecondition, "unsupported Docker platform variant %s/%s/%s", os, arch, variant)
	}
	return os + "/" + arch, nil
}

func quote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", `'\''`) + "'"
}
