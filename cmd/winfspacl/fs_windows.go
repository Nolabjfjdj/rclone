//go:build windows

package winfspacl

import (
	"context"
	"os"
	"strings"
	"sync"

	"github.com/rclone/rclone/cmd/winfspacl/manifest"
	"github.com/rclone/rclone/fs"
	"github.com/winfsp/go-winfsp"
	"golang.org/x/sys/windows"
)

// fileDirectoryFile is the FILE_DIRECTORY_FILE create option.
const fileDirectoryFile = 0x00000001

// statusUnexpectedIOError is STATUS_UNEXPECTED_IO_ERROR.
const statusUnexpectedIOError = windows.NTStatus(0xC00000E9)

// innerFS is the set of behaviours implemented by the go-winfsp gofs
// adapter, which does all the file work. Security is deliberately not
// taken from it: gofs answers every GetSecurity* call with the security
// descriptor of the rclone process and has no SetSecurity.
type innerFS interface {
	winfsp.BehaviourBase
	winfsp.BehaviourDefaultOptions
	winfsp.BehaviourGetSecurityByName
	winfsp.BehaviourGetSecurity
	winfsp.BehaviourCreate
	winfsp.BehaviourOverwrite
	winfsp.BehaviourCleanup
	winfsp.BehaviourRead
	winfsp.BehaviourWrite
	winfsp.BehaviourFlush
	winfsp.BehaviourGetFileInfo
	winfsp.BehaviourSetBasicInfo
	winfsp.BehaviourSetFileSize
	winfsp.BehaviourCanDelete
	winfsp.BehaviourRename
	winfsp.BehaviourReadDirectory
}

// aclFS layers real Windows security on top of the gofs adapter.
//
// WinFsp itself enforces the ACLs: it asks GetSecurityByName for the
// descriptor of the target (and of the parent when creating), performs
// the access check against it, and computes the inherited descriptor of
// new files before calling Create. This type therefore has to return the
// true descriptor for every path, store the one it receives at creation,
// and apply SetSecurity requests.
type aclFS struct {
	innerFS
	store *manifest.Store
	vfs   *vfsFS
	ctx   context.Context

	mu      sync.Mutex // serialises security changes
	handles sync.Map   // file handle (uintptr) -> path
	label   string
	labelMu sync.Mutex
}

var (
	_ winfsp.BehaviourBase              = (*aclFS)(nil)
	_ winfsp.BehaviourGetSecurityByName = (*aclFS)(nil)
	_ winfsp.BehaviourGetSecurity       = (*aclFS)(nil)
	_ winfsp.BehaviourSetSecurity       = (*aclFS)(nil)
	_ winfsp.BehaviourCreate            = (*aclFS)(nil)
	_ winfsp.BehaviourRename            = (*aclFS)(nil)
	_ winfsp.BehaviourGetVolumeInfo     = (*aclFS)(nil)
	_ winfsp.BehaviourSetVolumeLabel    = (*aclFS)(nil)
)

func parentOf(p string) string {
	p = manifest.Clean(p)
	if i := strings.LastIndexByte(p, '/'); i > 0 {
		return p[:i]
	}
	return "/"
}

// effectiveSDDL returns the descriptor of p: the stored one, or for
// objects the manifest has never seen (for example files that already
// existed on the remote), the one they would inherit from their parent.
func (a *aclFS) effectiveSDDL(p string, isDir bool) (string, error) {
	p = manifest.Clean(p)
	if sddl, ok := a.store.Get(p); ok {
		return sddl, nil
	}
	if p == "/" {
		return defaultRootSDDL, nil
	}
	parent, err := a.effectiveSDDL(parentOf(p), true)
	if err != nil {
		return "", err
	}
	return inheritedSDDL(parent, isDir)
}

func (a *aclFS) isDir(p string) (bool, error) {
	info, err := a.vfs.Stat(p)
	if err != nil {
		return false, err
	}
	return info.IsDir(), nil
}

// Open opens an existing file or directory.
func (a *aclFS) Open(ref *winfsp.FileSystemRef, name string, createOptions, grantedAccess uint32, info *winfsp.FSP_FSCTL_FILE_INFO) (uintptr, error) {
	if manifest.IsHidden(name) {
		return 0, os.ErrNotExist
	}
	innerGrantedAccess := grantedAccess
	// Existing directory opens are not guaranteed to carry
	// FILE_DIRECTORY_FILE in createOptions. Detect the actual object so
	// directory-specific rights (ADD_FILE, ADD_SUBDIRECTORY, DELETE_CHILD)
	// are not misinterpreted by gofs as file write-data access.
	if entry, statErr := a.vfs.Stat(name); statErr == nil && entry.IsDir() {
		// WinFsp has already checked the original grantedAccess against
		// the stored Windows ACL. gofs only needs a readable directory
		// handle for enumeration; retain the other rights for WinFsp's
		// handle-level operations, but remove the file-write bits before
		// gofs translates them into O_WRONLY/O_RDWR.
		innerGrantedAccess &^= windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA
	}
	h, err := a.innerFS.Open(ref, name, createOptions, innerGrantedAccess, info)
	if err != nil {
		return 0, err
	}
	a.handles.Store(h, manifest.Clean(name))
	return h, nil
}

// Close releases a file handle.
func (a *aclFS) Close(ref *winfsp.FileSystemRef, file uintptr) {
	a.handles.Delete(file)
	a.innerFS.Close(ref, file)
}

// GetSecurityByName returns the attributes and the true security
// descriptor of a path. WinFsp performs its access checks against it.
func (a *aclFS) GetSecurityByName(ref *winfsp.FileSystemRef, name string, flags winfsp.GetSecurityByNameFlags) (uint32, *windows.SECURITY_DESCRIPTOR, error) {
	if manifest.IsHidden(name) {
		return 0, nil, os.ErrNotExist
	}
	// Always ask the inner adapter for attributes together with its
	// (ignored) descriptor: go-winfsp v1.0.6 returns zero attributes when
	// only the attributes are requested.
	innerFlags := winfsp.GetExistenceOnly
	if flags != winfsp.GetExistenceOnly {
		innerFlags = winfsp.GetAttributesSecurity
	}
	attrs, _, err := a.innerFS.GetSecurityByName(ref, name, innerFlags)
	if err != nil || flags&winfsp.GetSecurityByName == 0 {
		return attrs, nil, err
	}
	isDir := attrs&windows.FILE_ATTRIBUTE_DIRECTORY != 0
	sddl, err := a.effectiveSDDL(name, isDir)
	if err != nil {
		return 0, nil, err
	}
	sd, err := sdFromSDDL(sddl)
	if err != nil {
		return 0, nil, err
	}
	return attrs, sd, nil
}

// GetSecurity returns the true security descriptor of an open file.
func (a *aclFS) GetSecurity(ref *winfsp.FileSystemRef, file uintptr) (*windows.SECURITY_DESCRIPTOR, error) {
	v, ok := a.handles.Load(file)
	if !ok {
		return nil, windows.STATUS_INVALID_HANDLE
	}
	p := v.(string)
	isDir, err := a.isDir(p)
	if err != nil {
		return nil, err
	}
	sddl, err := a.effectiveSDDL(p, isDir)
	if err != nil {
		return nil, err
	}
	return sdFromSDDL(sddl)
}

// SetSecurity applies the parts of desc selected by info to the existing
// descriptor and persists the result. Callers that edit permissions
// (Explorer, icacls) send only what changes, so the rest is preserved.
// WinFsp has already checked that the caller holds WRITE_DAC or
// WRITE_OWNER, as appropriate, on the handle.
func (a *aclFS) SetSecurity(ref *winfsp.FileSystemRef, file uintptr, info windows.SECURITY_INFORMATION, desc *windows.SECURITY_DESCRIPTOR) error {
	v, ok := a.handles.Load(file)
	if !ok {
		return windows.STATUS_INVALID_HANDLE
	}
	p := v.(string)
	isDir, err := a.isDir(p)
	if err != nil {
		return err
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	current, err := a.effectiveSDDL(p, isDir)
	if err != nil {
		return err
	}
	merged, err := mergeSDDL(current, info, desc)
	if err != nil {
		fs.Errorf(nil, "winfspacl: SetSecurity %q: %v", p, err)
		return err
	}
	previous, had := a.store.Get(p)
	a.store.Set(p, merged)
	// ACL edits are flushed synchronously: once the call returns, the
	// change is on the remote.
	if err := a.store.Flush(a.ctx); err != nil {
		fs.Errorf(nil, "winfspacl: persisting security of %q: %v", p, err)
		if had {
			a.store.Set(p, previous)
		} else {
			a.store.Delete(p)
		}
		return statusUnexpectedIOError
	}
	return nil
}

// Create creates a file or directory. WinFsp has already merged the
// inheritable ACEs of the parent with the creator's explicit descriptor,
// so sd is the final descriptor to record.
func (a *aclFS) Create(ref *winfsp.FileSystemRef, name string, createOptions, grantedAccess, fileAttributes uint32, sd *windows.SECURITY_DESCRIPTOR, allocationSize uint64, info *winfsp.FSP_FSCTL_FILE_INFO) (uintptr, error) {
	if manifest.IsHidden(name) {
		return 0, os.ErrPermission
	}
	isDir := createOptions&fileDirectoryFile != 0
	parentSDDL, err := a.effectiveSDDL(parentOf(name), true)
	if err != nil {
		return 0, err
	}
	var sddl string
	if sd != nil {
		sddl, err = autoInheritSDDL(parentSDDL, sd, isDir)
		if err != nil {
			// Keep the descriptor exactly as received rather than lose it.
			fs.Errorf(nil, "winfspacl: marking inherited ACEs of %q: %v", name, err)
			sddl = sd.String()
		}
	} else if sddl, err = inheritedSDDL(parentSDDL, isDir); err != nil {
		return 0, err
	}
	previous, had := a.store.Get(name)
	a.store.Set(name, sddl)
	h, err := a.innerFS.Create(ref, name, createOptions, grantedAccess, fileAttributes, sd, allocationSize, info)
	if err != nil {
		if had {
			a.store.Set(name, previous)
		} else {
			a.store.Delete(name)
		}
		return 0, err
	}
	a.handles.Store(h, manifest.Clean(name))
	return h, nil
}

// Rename renames a file or directory. The manifest is updated by vfsFS
// as part of the rename; open handles are re-pointed here.
func (a *aclFS) Rename(ref *winfsp.FileSystemRef, file uintptr, source, target string, replaceIfExist bool) error {
	if manifest.IsHidden(source) {
		return os.ErrNotExist
	}
	if manifest.IsHidden(target) {
		return os.ErrPermission
	}
	if err := a.innerFS.Rename(ref, file, source, target, replaceIfExist); err != nil {
		return err
	}
	oldP, newP := strings.ToLower(manifest.Clean(source)), manifest.Clean(target)
	a.handles.Range(func(k, v any) bool {
		p := v.(string)
		lp := strings.ToLower(p)
		switch {
		case lp == oldP:
			a.handles.Store(k, newP)
		case strings.HasPrefix(lp, oldP+"/"):
			a.handles.Store(k, newP+p[len(oldP):])
		}
		return true
	})
	return nil
}

const defaultVolumeSize = 8 << 40

// GetVolumeInfo reports the size of the remote when it is known.
func (a *aclFS) GetVolumeInfo(ref *winfsp.FileSystemRef, info *winfsp.FSP_FSCTL_VOLUME_INFO) error {
	total, _, free := a.vfs.v.Statfs()
	if total < 0 {
		total = defaultVolumeSize
	}
	if free < 0 || free > total {
		free = total
	}
	info.TotalSize, info.FreeSize = uint64(total), uint64(free)
	a.labelMu.Lock()
	defer a.labelMu.Unlock()
	label := windows.StringToUTF16(a.label)
	label = label[:len(label)-1] // drop terminating NUL
	if len(label) > len(info.VolumeLabel) {
		label = label[:len(info.VolumeLabel)]
	}
	info.VolumeLabelLength = 2 * uint16(copy(info.VolumeLabel[:], label))
	return nil
}

// SetVolumeLabel changes the volume label.
func (a *aclFS) SetVolumeLabel(ref *winfsp.FileSystemRef, label string, info *winfsp.FSP_FSCTL_VOLUME_INFO) error {
	a.labelMu.Lock()
	a.label = label
	a.labelMu.Unlock()
	return a.GetVolumeInfo(ref, info)
}
