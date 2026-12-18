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
	manifest  blobDescriptor
}

const imageIDFormat = `{{json .Id}}`
const imageIdentityFields = `"id":` + imageIDFormat + `,"descriptor":{{json (index . "Descriptor")}}`
const imageFormat = `{` + imageIdentityFields + `}`
const sourceFormat = `{"os":{{json (index . "Os")}},"architecture":{{json (index . "Architecture")}},"variant":{{json (index . "Variant")}},` + imageIdentityFields + `}`
const driverStatusFormat = `{"driver":{{json .Driver}},"status":{{json .DriverStatus}}}`

const (
	ociManifest    = "application/vnd.oci.image.manifest.v1+json"
	dockerManifest = "application/vnd.docker.distribution.manifest.v2+json"
	ociIndex       = "application/vnd.oci.image.index.v1+json"
	dockerIndex    = "application/vnd.docker.distribution.manifest.list.v2+json"
)

type inspectedImage struct {
	ID           string           `json:"id"`
	OS           string           `json:"os"`
	Architecture string           `json:"architecture"`
	Variant      string           `json:"variant"`
	Descriptor   *imageDescriptor `json:"descriptor"`
}

type imageDescriptor struct {
	blobDescriptor
	Annotations map[string]string `json:"annotations"`
}

type blobDescriptor struct {
	Digest    string `json:"digest"`
	MediaType string `json:"mediaType"`
	Size      int64  `json:"size"`
}

func (d blobDescriptor) isIndex() bool {
	return d.MediaType == ociIndex || d.MediaType == dockerIndex
}

func (d blobDescriptor) isManifest() bool {
	return d.MediaType == ociManifest || d.MediaType == dockerManifest
}

func parseImageInspect(output []byte) (inspectedImage, error) {
	var image inspectedImage
	if json.Unmarshal(output, &image) != nil || !imageIDPattern.MatchString(image.ID) ||
		(image.Descriptor != nil && image.Descriptor.Digest != image.ID) {
		return inspectedImage{}, fmt.Errorf("invalid image identity from Docker")
	}
	return image, nil
}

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

// Prepare resolves the tagged image in the active local Docker context. ID is
// the config digest used for cross-store equality. SourceID is the immutable
// handle passed back to the local daemon for export.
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
	inspected, err := parseImageInspect(output)
	if err != nil {
		return Image{}, dockerError(execution.ErrorKindLocalIO, "local Docker image %s did not resolve to one inspectable image", ref)
	}
	if inspected.Descriptor != nil && inspected.Descriptor.isIndex() {
		return Image{}, dockerError(execution.ErrorKindPrecondition,
			"local image %s is an image index; sshx only transfers single-platform images, not indexes or their attestations. "+
				"If attestations are not required for this transfer, rebuild with docker buildx build --platform=linux/amd64 --load --provenance=false --sbom=false -t %s . (use linux/arm64 for an ARM64 target)", ref, quote(ref))
	}
	platform, err := platformOf(inspected.OS, inspected.Architecture, inspected.Variant)
	if err != nil {
		return Image{}, err
	}
	image := Image{Reference: ref, Platform: platform, SourceID: inspected.ID}
	if inspected.Descriptor == nil {
		status, statusErr := exec.CommandContext(ctx, "docker", "info", "--format", driverStatusFormat).Output()
		if statusErr != nil {
			if ctx.Err() != nil {
				return Image{}, fmt.Errorf("identify local Docker image store: %w", ctx.Err())
			}
			return Image{}, dockerError(execution.ErrorKindLocalIO, "identify local Docker image store: %v", statusErr)
		}
		if err := requireClassicStore(status); err != nil {
			return Image{}, err
		}
		image.ID = inspected.ID
	} else {
		configID, proofErr := localManifestConfig(ctx, *inspected.Descriptor)
		if proofErr != nil {
			return Image{}, proofErr
		}
		image.ID, image.manifest = configID, inspected.Descriptor.blobDescriptor
	}
	return image, nil
}

// CheckPin accepts a config ID or the exact local manifest ID already bound to
// that config by Prepare. It does not resolve registry references or index IDs.
func (image Image) CheckPin(expected string) error {
	if expected == "" || expected == image.ID || expected == image.manifest.Digest {
		return nil
	}
	if image.manifest.Digest != "" {
		return dockerError(execution.ErrorKindPrecondition, "local %s resolves to config ID %s (Docker manifest ID %s), want %s", image.Reference, image.ID, image.SourceID, expected)
	}
	return dockerError(execution.ErrorKindPrecondition, "local %s resolves to config ID %s, want %s", image.Reference, image.ID, expected)
}

// An older API can omit the descriptor even for a containerd-backed image.
// Only the classic store's .Id is a config digest without manifest evidence.
func requireClassicStore(status []byte) error {
	var info struct {
		Driver string     `json:"driver"`
		Status [][]string `json:"status"`
	}
	if json.Unmarshal(status, &info) != nil || info.Driver == "" {
		return dockerError(execution.ErrorKindProtocol, "Docker did not report its image store type")
	}
	for _, row := range info.Status {
		if len(row) != 2 {
			return dockerError(execution.ErrorKindProtocol, "Docker did not report its image store type")
		}
		if row[0] == "driver-type" {
			return dockerError(execution.ErrorKindPrecondition, "Docker did not provide an image descriptor; for the containerd image store use a Docker client and server with Engine API 1.48 or newer without an older API override")
		}
	}
	return nil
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
