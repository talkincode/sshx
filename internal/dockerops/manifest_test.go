package dockerops

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"text/template"

	"github.com/stretchr/testify/require"
	"github.com/talkincode/sshx/internal/execution"
)

func makeTestManifest(mediaType, configID string) (string, blobDescriptor) {
	configType := "application/vnd.oci.image.config.v1+json"
	if mediaType == dockerManifest {
		configType = "application/vnd.docker.container.image.v1+json"
	}
	manifest := fmt.Sprintf(`{"schemaVersion":2,"mediaType":%q,"config":{"mediaType":%q,"digest":%q,"size":123},"layers":[]}`, mediaType, configType, configID)
	return manifest, testBlob(mediaType, manifest)
}

func testBlob(mediaType, data string) blobDescriptor {
	return blobDescriptor{MediaType: mediaType, Digest: fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(data))), Size: int64(len(data))}
}

func testInspectJSON(t *testing.T, id string, d *imageDescriptor) string {
	t.Helper()
	data, err := json.Marshal(inspectedImage{ID: id, OS: "linux", Architecture: "amd64", Descriptor: d})
	require.NoError(t, err)
	return string(data)
}

func formattedInspect(t *testing.T, format, raw string) string {
	t.Helper()
	tmpl, err := template.New("inspect").Option("missingkey=error").Funcs(template.FuncMap{
		"json": func(v any) (string, error) {
			b, marshalErr := json.Marshal(v)
			return string(b), marshalErr
		},
	}).Parse(format)
	require.NoError(t, err)
	var data any
	decoder := json.NewDecoder(strings.NewReader(raw))
	decoder.UseNumber()
	require.NoError(t, decoder.Decode(&data))
	var out bytes.Buffer
	require.NoError(t, tmpl.Execute(&out, data))
	return out.String()
}

func manifestArchive(t *testing.T, descriptor blobDescriptor, records ...string) []byte {
	t.Helper()
	var buf bytes.Buffer
	writer := tar.NewWriter(&buf)
	for _, record := range records {
		require.NoError(t, writer.WriteHeader(&tar.Header{Name: descriptor.blobPath(), Mode: 0o600, Size: int64(len(record))}))
		_, err := writer.Write([]byte(record))
		require.NoError(t, err)
	}
	require.NoError(t, writer.Close())
	return buf.Bytes()
}

func TestPrepareAndPinClassicImageWithoutExport(t *testing.T) {
	inspect := formattedInspect(t, sourceFormat, `{"Id":"`+fixtureID+`","Os":"linux","Architecture":"amd64"}`)
	installTestDocker(t, `case "$1 $2" in
'image inspect') printf '%s\n' `+quote(inspect)+` ;;
'info --format') printf '%s\n' `+quote(classicStoreStatus)+` ;;
*) exit 17 ;;
esac`)
	image, err := Prepare(t.Context(), fixtureImage().Reference)
	require.NoError(t, err)
	require.Equal(t, fixtureID, image.ID)
	require.Equal(t, fixtureID, image.SourceID)
	require.NoError(t, image.CheckPin(fixtureID))
	require.Equal(t, execution.ErrorKindPrecondition, execution.Classify(image.CheckPin(fixtureSource)))
}

func TestContainerInspectTemplateCapturesExactManifestOrAbsentDescriptor(t *testing.T) {
	base := fmt.Sprintf(`{"Id":%q,"Image":%q,"State":{"Status":"running"},"Config":{"Labels":{}}`, containerID, fixtureSource)
	classic := formattedInspect(t, containerFormat, base+`}`)
	require.Equal(t, containerID+" "+fixtureSource+" running none service - - -", classic)
	_, descriptor := makeTestManifest(ociManifest, fixtureID)
	manifest := formattedInspect(t, containerFormat, base+fmt.Sprintf(`,"ImageManifestDescriptor":{"digest":%q,"mediaType":%q,"size":%d}}`, descriptor.Digest, descriptor.MediaType, descriptor.Size))
	require.Equal(t, fmt.Sprintf("%s %s running none service %s %s %d", containerID, fixtureSource, descriptor.Digest, descriptor.MediaType, descriptor.Size), manifest)
}

func TestPrepareProvesManifestConfigBeforeAcceptingEitherPin(t *testing.T) {
	for _, mediaType := range []string{ociManifest, dockerManifest} {
		t.Run(mediaType, func(t *testing.T) {
			manifest, descriptor := makeTestManifest(mediaType, fixtureID)
			for _, tc := range []struct {
				name, hint, wantError string
				records               []string
			}{
				{name: "no annotation", records: []string{manifest}},
				{name: "correct annotation", hint: fixtureID, records: []string{manifest}},
				{name: "misleading annotation", hint: oldID, records: []string{manifest}, wantError: "config.digest does not match"},
				{name: "substituted blob", hint: fixtureID, records: []string{strings.Replace(manifest, fixtureID, oldID, 1)}, wantError: "does not match its SHA-256 descriptor"},
				{name: "no addressed blob", hint: fixtureID, wantError: "expected manifest blob missing"},
				{name: "duplicate archive entries", hint: fixtureID, records: []string{manifest, manifest}, wantError: "duplicate manifest blob"},
			} {
				t.Run(tc.name, func(t *testing.T) {
					d := imageDescriptor{blobDescriptor: descriptor}
					if tc.hint != "" {
						d.Annotations = map[string]string{"config.digest": tc.hint}
					}
					archive := filepath.Join(t.TempDir(), "image.tar")
					require.NoError(t, os.WriteFile(archive, manifestArchive(t, descriptor, tc.records...), 0o600))
					t.Setenv("TEST_DOCKER_ARCHIVE", archive)
					installTestDocker(t, `case "$1 $2" in
'image inspect') printf '%s\n' `+quote(testInspectJSON(t, d.Digest, &d))+` ;;
'image save') test "$3" = `+quote(d.Digest)+` || exit 17; exec /bin/cat "$TEST_DOCKER_ARCHIVE" ;;
*) exit 17 ;;
esac`)
					image, err := Prepare(t.Context(), fixtureImage().Reference)
					if tc.wantError != "" {
						require.Equal(t, execution.ErrorKindPrecondition, execution.Classify(err))
						require.ErrorContains(t, err, tc.wantError)
						require.Empty(t, image.ID)
						return
					}
					require.NoError(t, err)
					require.Equal(t, fixtureID, image.ID)
					require.Equal(t, d.Digest, image.SourceID)
					require.NoError(t, image.CheckPin(fixtureID))
					require.NoError(t, image.CheckPin(d.Digest))
					require.Equal(t, execution.ErrorKindPrecondition, execution.Classify(image.CheckPin(oldID)))
				})
			}
		})
	}
}

func TestPrepareRejectsIndexesAndUnidentifiedContainerdImages(t *testing.T) {
	for _, mediaType := range []string{ociIndex, dockerIndex} {
		t.Run(mediaType, func(t *testing.T) {
			output := testInspectJSON(t, fixtureSource, &imageDescriptor{
				blobDescriptor: blobDescriptor{MediaType: mediaType, Digest: fixtureSource, Size: 200},
				Annotations:    map[string]string{"config.digest": fixtureID},
			})
			installTestDocker(t, `test "$1 $2" = 'image inspect' || exit 17; printf '%s\n' `+quote(output))
			_, err := Prepare(t.Context(), fixtureImage().Reference)
			require.Equal(t, execution.ErrorKindPrecondition, execution.Classify(err))
			require.ErrorContains(t, err, "image index")
			require.ErrorContains(t, err, "--load --provenance=false --sbom=false")
			require.ErrorContains(t, err, "If attestations are not required")
		})
	}
	t.Run("descriptor not exposed by old API", func(t *testing.T) {
		output := testInspectJSON(t, fixtureSource, nil)
		installTestDocker(t, `case "$1 $2" in
'image inspect') printf '%s\n' `+quote(output)+` ;;
'info --format') printf '%s\n' '{"driver":"overlayfs","status":[["driver-type","io.containerd.snapshotter.v1"]]}' ;;
*) exit 17 ;;
esac`)
		_, err := Prepare(t.Context(), fixtureImage().Reference)
		require.Equal(t, execution.ErrorKindPrecondition, execution.Classify(err))
		require.ErrorContains(t, err, "Engine API 1.48 or newer")
	})
}

func TestManifestProofRejectsAmbiguousConfigAndWrongDocumentType(t *testing.T) {
	manifest, _ := makeTestManifest(ociManifest, fixtureID)
	for _, doc := range []string{
		strings.Replace(manifest, `"config":`, `"Config":{},"config":`, 1),
		strings.Replace(manifest, `"digest":`, `"digest":"`+oldID+`","digest":`, 1),
		strings.Replace(manifest, `"digest":`, `"dige\u017ft":"`+oldID+`","digest":`, 1),
		strings.Replace(manifest, `"layers":`, `"manifests":[],"layers":`, 1),
		strings.Replace(manifest, `"layers":`, `"artifactType":"application/vnd.example.attestation","layers":`, 1),
		strings.Replace(manifest, `"layers":`, `"subject":{},"layers":`, 1),
		strings.Replace(manifest, `"layers":[]`, `"layers":null`, 1),
	} {
		_, err := manifestConfigID([]byte(doc), testBlob(ociManifest, doc))
		require.Error(t, err, doc)
	}
}
