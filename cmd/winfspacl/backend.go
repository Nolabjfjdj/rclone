package winfspacl

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/rclone/rclone/cmd/winfspacl/manifest"
	"github.com/rclone/rclone/fs"
	"github.com/rclone/rclone/fs/operations"
)

// maxManifestSize bounds how much of the manifest is read into memory.
const maxManifestSize = 256 << 20

// fsBackend stores the manifest as an object at the root of an rclone
// remote. When the remote is a crypt remote the object is encrypted.
//
// The version token is the SHA-256 of the content: modification times
// and sizes are too coarse to detect concurrent updates reliably.
// Store re-reads the current content before writing, which detects
// other writers; rclone remotes offer no atomic compare-and-swap, so a
// narrow window remains between that check and the write.
type fsBackend struct {
	f fs.Fs
}

func contentVersion(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// Load implements manifest.Backend.
func (b *fsBackend) Load(ctx context.Context) ([]byte, string, error) {
	o, err := b.f.NewObject(ctx, manifest.FileName)
	if errors.Is(err, fs.ErrorObjectNotFound) {
		return nil, "", nil
	}
	if err != nil {
		return nil, "", err
	}
	rc, err := o.Open(ctx)
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = rc.Close() }()
	data, err := io.ReadAll(io.LimitReader(rc, maxManifestSize))
	if err != nil {
		return nil, "", err
	}
	return data, contentVersion(data), nil
}

// Store implements manifest.Backend.
func (b *fsBackend) Store(ctx context.Context, data []byte, expect string) (string, error) {
	_, current, err := b.Load(ctx)
	if err != nil {
		return "", fmt.Errorf("checking current manifest: %w", err)
	}
	if current != expect {
		return "", manifest.ErrConflict
	}
	in := io.NopCloser(bytes.NewReader(data))
	if _, err := operations.Rcat(ctx, b.f, manifest.FileName, in, time.Now(), nil); err != nil {
		return "", err
	}
	return contentVersion(data), nil
}
