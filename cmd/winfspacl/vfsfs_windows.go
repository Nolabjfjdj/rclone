//go:build windows

package winfspacl

import (
	"errors"
	"os"

	"github.com/rclone/rclone/cmd/winfspacl/manifest"
	"github.com/rclone/rclone/vfs"
	"github.com/winfsp/go-winfsp/gofs"
	"golang.org/x/sys/windows"
)

// vfsFS adapts an rclone VFS to the gofs.FileSystem interface and hides
// the ACL manifest. Operations that move or remove entries notify the
// manifest so that security descriptors follow their files.
type vfsFS struct {
	v        *vfs.VFS
	onRename func(oldName, newName string)
	onRemove func(name string)
}

var _ gofs.FileSystem = (*vfsFS)(nil)

// statusMediaWriteProtected is STATUS_MEDIA_WRITE_PROTECTED.
const statusMediaWriteProtected = windows.NTStatus(0xC00000A2)

// translateError maps VFS errors to errors WinFsp can report faithfully.
func translateError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, vfs.ENOTEMPTY):
		return windows.STATUS_DIRECTORY_NOT_EMPTY
	case errors.Is(err, vfs.EROFS):
		return statusMediaWriteProtected
	}
	return err
}

func (f *vfsFS) OpenFile(name string, flag int, perm os.FileMode) (gofs.File, error) {
	if manifest.IsHidden(name) {
		return nil, os.ErrNotExist
	}
	clean := manifest.Clean(name)
	h, err := f.v.OpenFile(clean, flag, perm)
	if err != nil {
		return nil, translateError(err)
	}
	return &vfsFile{Handle: h, root: clean == "/"}, nil
}

func (f *vfsFS) Mkdir(name string, perm os.FileMode) error {
	if manifest.IsHidden(name) {
		return os.ErrPermission
	}
	return translateError(f.v.Mkdir(manifest.Clean(name), perm))
}

func (f *vfsFS) Stat(name string) (os.FileInfo, error) {
	if manifest.IsHidden(name) {
		return nil, os.ErrNotExist
	}
	node, err := f.v.Stat(manifest.Clean(name))
	if err != nil {
		return nil, translateError(err)
	}
	return node, nil
}

func (f *vfsFS) Rename(source, target string) error {
	if manifest.IsHidden(source) {
		return os.ErrNotExist
	}
	if manifest.IsHidden(target) {
		return os.ErrPermission
	}
	if err := f.v.Rename(manifest.Clean(source), manifest.Clean(target)); err != nil {
		return translateError(err)
	}
	if f.onRename != nil {
		f.onRename(source, target)
	}
	return nil
}

func (f *vfsFS) Remove(name string) error {
	if manifest.IsHidden(name) {
		return os.ErrNotExist
	}
	if err := f.v.Remove(manifest.Clean(name)); err != nil {
		return translateError(err)
	}
	if f.onRemove != nil {
		f.onRemove(name)
	}
	return nil
}

// vfsFile adapts a vfs.Handle to gofs.File. The embedded handle provides
// Read, Write, ReadAt, WriteAt, Seek, Stat and Truncate; the methods below
// adapt the rest. In particular rclone handles are finished with Release,
// not Close, so Close is mapped to Release.
type vfsFile struct {
	vfs.Handle
	root bool
}

var _ gofs.File = (*vfsFile)(nil)

// Close finishes the handle (this is rclone's Release).
func (f *vfsFile) Close() error {
	return translateError(f.Handle.Release())
}

// Sync flushes pending writes of the handle.
func (f *vfsFile) Sync() error {
	return translateError(f.Handle.Sync())
}

// Readdir lists the directory without the manifest, which lives at the
// root of the remote.
func (f *vfsFile) Readdir(count int) ([]os.FileInfo, error) {
	for {
		entries, err := f.Handle.Readdir(count)
		if f.root {
			kept := entries[:0]
			for _, e := range entries {
				if !manifest.IsHidden(e.Name()) {
					kept = append(kept, e)
				}
			}
			entries = kept
		}
		// Do not report an empty batch that was only the manifest as
		// the end of the directory.
		if len(entries) == 0 && err == nil && count > 0 {
			continue
		}
		return entries, translateError(err)
	}
}
