package dockerops

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/talkincode/sshx/internal/execution"
)

const maxManifestBytes = 1 << 20

func (d blobDescriptor) validManifest() bool {
	return d.isManifest() && imageIDPattern.MatchString(d.Digest) && d.Size > 0 && d.Size <= maxManifestBytes
}

func (d blobDescriptor) blobPath() string {
	return "blobs/sha256/" + strings.TrimPrefix(d.Digest, "sha256:")
}

func localManifestConfig(ctx context.Context, descriptor imageDescriptor) (string, error) {
	if !descriptor.validManifest() {
		return "", dockerError(execution.ErrorKindPrecondition, "local Docker image does not have a supported single-image manifest descriptor")
	}
	// The manifest export is read-only and uses the immutable ID, not the tag.
	// Do not rely on config.digest annotations, which are outside the hashed blob.
	childCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := exec.CommandContext(childCtx, "docker", "image", "save", descriptor.Digest) // #nosec G204 -- fixed command and validated SHA-256 digest.
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return "", dockerError(execution.ErrorKindLocalIO, "open local Docker export: %v", err)
	}
	defer func() { _ = stdout.Close() }() //nolint:errcheck // Cmd.Wait already closes the pipe after a successful start.
	if startErr := cmd.Start(); startErr != nil {
		return "", dockerError(execution.ErrorKindLocalIO, "start local Docker export: %v", startErr)
	}
	stop := context.AfterFunc(childCtx, func() { _ = stdout.Close() }) //nolint:errcheck // Cancel an outstanding read.
	defer stop()
	data, readErr := readManifestBlob(stdout, descriptor.blobDescriptor)
	if readErr != nil {
		cancel()
	}
	commandErr := cmd.Wait()
	if ctx.Err() != nil {
		return "", fmt.Errorf("read local Docker manifest: %w", ctx.Err())
	}
	if readErr != nil {
		return "", dockerError(execution.ErrorKindPrecondition, "cannot prove config ID for local Docker manifest %s: %v", descriptor.Digest, readErr)
	}
	if commandErr != nil {
		return "", dockerError(execution.ErrorKindLocalIO, "export local Docker manifest %s: %v", descriptor.Digest, commandErr)
	}
	configID, err := manifestConfigID(data, descriptor.blobDescriptor)
	if err == nil {
		err = descriptor.checkConfigHint(configID)
	}
	if err != nil {
		return "", dockerError(execution.ErrorKindPrecondition, "cannot prove config ID for local Docker manifest %s: %v", descriptor.Digest, err)
	}
	return configID, nil
}

func readManifestBlob(archive io.Reader, descriptor blobDescriptor) ([]byte, error) {
	reader := tar.NewReader(archive)
	var data []byte
	for {
		header, err := reader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("invalid Docker image archive")
		}
		if header.Name != descriptor.blobPath() {
			continue
		}
		if data != nil || header.Typeflag != tar.TypeReg || header.Size != descriptor.Size {
			return nil, fmt.Errorf("invalid or duplicate manifest blob in Docker image archive")
		}
		data, err = io.ReadAll(reader)
		if err != nil {
			return nil, fmt.Errorf("incomplete manifest blob in Docker image archive")
		}
	}
	if _, err := io.Copy(io.Discard, archive); err != nil {
		return nil, fmt.Errorf("incomplete Docker image archive")
	}
	if data == nil {
		return nil, fmt.Errorf("expected manifest blob missing from Docker image archive")
	}
	return data, nil
}

func (d imageDescriptor) checkConfigHint(configID string) error {
	if hinted, present := d.Annotations["config.digest"]; present && hinted != configID {
		return fmt.Errorf("descriptor config.digest does not match the manifest")
	}
	return nil
}

func manifestConfigID(data []byte, descriptor blobDescriptor) (string, error) {
	if int64(len(data)) != descriptor.Size || fmt.Sprintf("sha256:%x", sha256.Sum256(data)) != descriptor.Digest {
		return "", fmt.Errorf("manifest blob does not match its SHA-256 descriptor")
	}
	object, err := uniqueJSONObject(data)
	if err != nil {
		return "", err
	}
	var manifest struct {
		Version      int               `json:"schemaVersion"`
		MediaType    string            `json:"mediaType"`
		ArtifactType string            `json:"artifactType"`
		Subject      *json.RawMessage  `json:"subject"`
		Layers       []json.RawMessage `json:"layers"`
	}
	if json.Unmarshal(data, &manifest) != nil || manifest.Version != 2 || manifest.Layers == nil ||
		(manifest.MediaType != "" && manifest.MediaType != descriptor.MediaType) ||
		manifest.ArtifactType != "" || manifest.Subject != nil || object["MANIFESTS"] != nil {
		return "", fmt.Errorf("not a single-image manifest")
	}
	config := object["CONFIG"]
	if _, err := uniqueJSONObject(config); err != nil {
		return "", fmt.Errorf("invalid or ambiguous image config descriptor")
	}
	var cfg blobDescriptor
	if json.Unmarshal(config, &cfg) != nil || !imageIDPattern.MatchString(cfg.Digest) || cfg.Size <= 0 ||
		(cfg.MediaType != "application/vnd.oci.image.config.v1+json" && cfg.MediaType != "application/vnd.docker.container.image.v1+json") {
		return "", fmt.Errorf("invalid image config descriptor")
	}
	return cfg.Digest, nil
}

// Go's ordinary JSON decoder keeps one value when keys repeat. Such a document
// is not evidence that Docker and sshx agree on the referenced config.
func uniqueJSONObject(data []byte) (map[string]json.RawMessage, error) {
	if !utf8.Valid(data) {
		return nil, fmt.Errorf("expected UTF-8 manifest JSON")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return nil, fmt.Errorf("expected a manifest JSON object")
	}
	fields := make(map[string]json.RawMessage)
	for decoder.More() {
		token, err = decoder.Token()
		key, ok := token.(string)
		if err != nil || !ok {
			return nil, fmt.Errorf("invalid manifest JSON property")
		}
		// Fold to the smallest rune in each case-fold cycle, matching the
		// decoder's case-insensitive struct field matching (including Unicode).
		key = strings.Map(func(r rune) rune {
			for {
				next := unicode.SimpleFold(r)
				if next <= r {
					return next
				}
				r = next
			}
		}, key)
		if _, present := fields[key]; present {
			return nil, fmt.Errorf("ambiguous manifest JSON properties")
		}
		var value json.RawMessage
		if decodeErr := decoder.Decode(&value); decodeErr != nil {
			return nil, fmt.Errorf("invalid manifest JSON property value")
		}
		fields[key] = value
	}
	if token, err = decoder.Token(); err != nil || token != json.Delim('}') {
		return nil, fmt.Errorf("incomplete manifest JSON object")
	}
	if _, err = decoder.Token(); err != io.EOF {
		return nil, fmt.Errorf("unexpected content after manifest JSON object")
	}
	return fields, nil
}
