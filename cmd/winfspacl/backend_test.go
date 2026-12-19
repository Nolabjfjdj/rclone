package winfspacl

import (
	"context"
	"errors"
	"testing"

	_ "github.com/rclone/rclone/backend/local"
	"github.com/rclone/rclone/cmd/winfspacl/manifest"
	"github.com/rclone/rclone/fs"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newLocalFs(t *testing.T) fs.Fs {
	t.Helper()
	f, err := fs.NewFs(context.Background(), t.TempDir())
	require.NoError(t, err)
	return f
}

func TestFsBackendRoundTrip(t *testing.T) {
	ctx := context.Background()
	b := &fsBackend{f: newLocalFs(t)}

	data, version, err := b.Load(ctx)
	require.NoError(t, err)
	assert.Nil(t, data)
	assert.Equal(t, "", version)

	v1, err := b.Store(ctx, []byte(`{"version":1}`), "")
	require.NoError(t, err)
	data, version, err = b.Load(ctx)
	require.NoError(t, err)
	assert.Equal(t, `{"version":1}`, string(data))
	assert.Equal(t, v1, version)

	// A writer holding a stale version must be rejected, not overwrite.
	_, err = b.Store(ctx, []byte(`{"version":1,"x":1}`), "")
	assert.True(t, errors.Is(err, manifest.ErrConflict), "got %v", err)
	_, err = b.Store(ctx, []byte(`{"version":1,"x":1}`), "stale")
	assert.True(t, errors.Is(err, manifest.ErrConflict), "got %v", err)

	v2, err := b.Store(ctx, []byte(`{"version":1,"x":2}`), v1)
	require.NoError(t, err)
	assert.NotEqual(t, v1, v2)
}

func TestManifestOverFs(t *testing.T) {
	ctx := context.Background()
	f := newLocalFs(t)

	s, err := manifest.Open(ctx, &fsBackend{f: f}, true)
	require.NoError(t, err)
	s.Set("/", "O:BAG:SYD:P(A;OICI;FA;;;WD)")
	s.Set("/dir/file.txt", "D:(A;;FR;;;BU)")
	require.NoError(t, s.Flush(ctx))

	// Reopening models unmount followed by mount.
	s2, err := manifest.Open(ctx, &fsBackend{f: f}, true)
	require.NoError(t, err)
	got, ok := s2.Get("/DIR/file.txt")
	assert.True(t, ok)
	assert.Equal(t, "D:(A;;FR;;;BU)", got)
}
