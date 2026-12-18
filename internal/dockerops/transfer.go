package dockerops

import (
	"compress/gzip"
	"context"
	"io"
	"os/exec"
	"strings"

	"github.com/talkincode/sshx/internal/execution"
)

func (o *operation) streamImage(ctx context.Context) (string, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	reader, writer := io.Pipe()
	defer func() { _ = reader.Close() }() //nolint:errcheck // io.PipeReader.Close always returns nil
	producer := make(chan error, 1)
	go func() {
		cmd := exec.CommandContext(ctx, "docker", "image", "save", o.image.SourceID) // #nosec G204 -- fixed executable and subcommand with a validated SHA-256 image ID.
		cmd.Stdout = writer
		var archive *gzip.Writer
		if o.opts.Compression == "gzip" {
			archive = gzip.NewWriter(writer)
			cmd.Stdout = archive
		}
		err := cmd.Run()
		if archive != nil {
			if closeErr := archive.Close(); err == nil {
				err = closeErr
			}
		}
		producer <- err
		_ = writer.CloseWithError(err)
	}()
	counted := &transferReader{PipeReader: reader, progress: o.opts.Progress}
	res, runErr := o.remote.RunCommandStream("docker image load --quiet", counted, o.opts.UseSudo)
	o.outcome.BytesSent = counted.bytes
	o.noteMutation(res)
	_ = reader.Close() //nolint:errcheck // io.PipeReader.Close always returns nil
	var producerErr error
	select {
	case producerErr = <-producer:
	default:
		cancel()
		producerErr = <-producer
	}
	if err := commandError(res, runErr, "load Docker image on remote daemon"); err != nil {
		return "", err
	}
	if producerErr != nil {
		return "", dockerError(execution.ErrorKindLocalIO, "export local Docker image: %v", producerErr)
	}
	// A containerd destination can assign a different manifest ID when loading
	// a classic archive. Treat a single reported ID only as a lookup candidate;
	// availableImage still checks the exact runtime ID and expected config digest.
	if id, found := strings.CutPrefix(strings.TrimSpace(res.Stdout), "Loaded image ID: "); found && imageIDPattern.MatchString(id) {
		return id, nil
	}
	return "", nil
}

type transferReader struct {
	*io.PipeReader
	progress func(int64)
	bytes    int64
}

func (r *transferReader) Read(buffer []byte) (int, error) {
	n, err := r.PipeReader.Read(buffer)
	r.bytes += int64(n)
	if n > 0 && r.progress != nil {
		r.progress(r.bytes)
	}
	return n, err
}

func (o *operation) tagImage(runtimeID string) error {
	// Check the current tag in the same remote command that would publish it.
	// The daemon supplies no compare-and-swap operation, so report and verify
	// the final tag before a Compose deployment can use it.
	command := `current=$(docker image inspect --format ` + quote(imageIDFormat) + ` ` + quote(o.image.Reference) + ` 2>&1)
if [ "$?" = 0 ]; then
    case "$current" in
        ` + quote(`"`+runtimeID+`"`) + `) printf '%s\n' unchanged; exit 0 ;;
        *) exit 41 ;;
    esac
fi
case "$current" in
    *'No such image:'*|*'No such object:'*) ;;
    *) exit 42 ;;
esac
docker image tag ` + quote(runtimeID) + ` ` + quote(o.image.Reference) + ` && printf '%s\n' tagged`
	res, runErr := o.read(command)
	o.noteMutation(res)
	if runErr == nil && res.ExitCode == 41 {
		return dockerError(execution.ErrorKindPrecondition, "remote tag %s was assigned to another image; use a new version tag", o.image.Reference)
	}
	if err := commandError(res, runErr, "publish Docker image tag"); err != nil {
		return err
	}
	o.outcome.TagPublished = strings.TrimSpace(res.Stdout) == "tagged"
	verified, err := o.checkTag()
	if err != nil {
		return err
	}
	if !verified {
		return dockerError("verification_failed", "remote tag %s could not be verified after publication", o.image.Reference)
	}
	o.outcome.ImageVerified = true
	return nil
}
