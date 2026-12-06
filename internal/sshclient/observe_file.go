package sshclient

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"strings"

	"github.com/pkg/sftp"
)

// ObserveRegularFile hashes one remote path without modifying it or creating a
// local copy. SFTP v3 cannot lock the path or distinguish replacements with
// identical metadata. This is an observation of the bytes read, not a snapshot.
func (c *SSHClient) ObserveRegularFile(remotePath string) (digest string, err error) {
	if remotePath == "" || strings.ContainsRune(remotePath, 0) {
		return "", boundaryError("config", "observe remote file", errors.New("specify a nonempty SFTP path without NUL"))
	}
	ctx := c.transportContext()
	if c.config != nil && c.config.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.config.Timeout)
		defer cancel()
		// pkg/sftp does not accept contexts for Open/Fstat/Read/Close.
		stop := context.AfterFunc(ctx, func() {
			_ = c.Close() //nolint:errcheck // deadline must interrupt blocked SFTP requests
		})
		defer stop()
	}
	defer func() {
		if cause := ctx.Err(); cause != nil {
			err = boundaryError("remote_io", "observe remote file", cause)
		}
		if err != nil {
			digest = ""
		}
	}()
	client, err := c.newSFTPClient()
	if err != nil {
		return "", err
	}
	defer closeSFTP(client, &err)
	// Preserve the caller's slash-separated path, including relative paths and
	// '..' after a directory symlink. Local filepath normalization changes these.
	before, err := client.Lstat(remotePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", boundaryError("not_found", "inspect remote file", os.ErrNotExist)
		}
		return "", observeFileError("inspect remote file", err)
	}
	if metadataErr := observedTypeKnown(before); metadataErr != nil {
		return "", metadataErr
	}
	if !before.Mode().IsRegular() {
		return "", boundaryError("not_regular", "inspect remote file", errors.New("expected a regular file"))
	}
	if before.Size() < 0 || before.Size() == math.MaxInt64 {
		return "", boundaryError("remote_io", "inspect remote file", errors.New("invalid remote file size"))
	}
	digest, err = hashObservedFile(ctx, client, remotePath, before)
	if err != nil {
		return "", err
	}
	after, err := client.Lstat(remotePath)
	if err != nil {
		return "", observeFileError("recheck remote file", err)
	}
	return digest, checkObservedMetadata(before, after)
}

// Once a regular file has been observed, disappearance indicates a change
// during the read. Only an initial path lookup can establish a missing file.
func observeFileError(op string, err error) error {
	switch {
	case errors.Is(err, os.ErrPermission):
		return boundaryError("permission_denied", op, os.ErrPermission)
	case errors.Is(err, os.ErrNotExist):
		return boundaryError("file_changed", op, os.ErrNotExist)
	default:
		return boundaryError("remote_io", op, err)
	}
}

func checkObservedMetadata(before, observed os.FileInfo) error {
	if err := observedTypeKnown(observed); err != nil {
		return err
	}
	if !observed.Mode().IsRegular() || before.Size() != observed.Size() || !before.ModTime().Equal(observed.ModTime()) {
		return boundaryError("file_changed", "observe remote file", errors.New("type, size or modification time changed during observation"))
	}
	return nil
}

func observedTypeKnown(info os.FileInfo) error {
	// SFTP v3 may omit file-type bits. pkg/sftp maps absent bits to the same
	// Go FileMode as a regular file, so inspect the wire mode before trusting it.
	const typeMask, regular = 0o170000, 0o100000
	if stat, ok := info.Sys().(*sftp.FileStat); ok && info.Mode().IsRegular() && stat.Mode&typeMask != regular {
		return boundaryError("remote_io", "inspect remote file", errors.New("server did not report a recognized file type"))
	}
	return nil
}

func checkObservedHandle(file *sftp.File, before os.FileInfo) error {
	info, err := file.Stat()
	if err != nil {
		var status *sftp.StatusError
		if errors.As(err, &status) && status.FxCode() == sftp.ErrSSHFxOpUnsupported {
			// Some servers only support path metadata. The caller also checks
			// both Lstat observations and the exact byte count.
			return nil
		}
		return observeFileError("inspect open remote file", err)
	}
	return checkObservedMetadata(before, info)
}

func hashObservedFile(ctx context.Context, client *sftp.Client, remotePath string, before os.FileInfo) (digest string, err error) {
	file, err := client.Open(remotePath)
	if err != nil {
		return "", observeFileError("open remote file", err)
	}
	defer func() {
		if closeErr := file.Close(); closeErr != nil && err == nil {
			digest, err = "", observeFileError("close remote file", closeErr)
		}
	}()
	if metadataErr := checkObservedHandle(file, before); metadataErr != nil {
		return "", metadataErr
	}
	hash := sha256.New()
	count, err := copyBoundary(ctx, hash, io.LimitReader(file, before.Size()+1), "remote_io", "local_io")
	if err != nil {
		return "", observeFileError("hash remote file", err)
	}
	if count != before.Size() {
		return "", boundaryError("file_changed", "hash remote file", fmt.Errorf("expected %d bytes, read %d", before.Size(), count))
	}
	if metadataErr := checkObservedHandle(file, before); metadataErr != nil {
		return "", metadataErr
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}
