//go:build windows

// Package winfspacl implements `rclone mountacl`, a Windows only mount
// that uses WinFsp natively (through go-winfsp) instead of cgofuse so
// that real Windows security descriptors can be stored and enforced.
//
// Descriptors are kept in a manifest on the mounted remote, see the
// manifest package.
package winfspacl

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/rclone/rclone/cmd/mountlib"
	"github.com/rclone/rclone/cmd/winfspacl/manifest"
	"github.com/rclone/rclone/fs"
	"github.com/rclone/rclone/lib/buildinfo"
	"github.com/rclone/rclone/lib/file"
	"github.com/rclone/rclone/vfs"
	"github.com/winfsp/go-winfsp"
	"github.com/winfsp/go-winfsp/gofs"
)

const (
	commandName   = "mountacl"
	flushInterval = 2 * time.Second
)

func init() {
	mountlib.NewMountCommand(commandName, false, mount)
	mountlib.AddRc(commandName, mount)
	buildinfo.Tags = append(buildinfo.Tags, "winfspacl")
}

// resolveMountpoint normalises the mountpoint to what WinFsp expects. A
// network share path such as \\server\share is mounted on an unused drive
// letter with the share as volume prefix, like the cmount based mount does;
// such a share is reachable from every logon session.
func resolveMountpoint(mountpoint string) (drive, prefix string, err error) {
	unused := func() (string, error) {
		letter := file.FindUnusedDriveLetter()
		if letter == 0 {
			return "", errors.New("could not find unused drive letter")
		}
		return string(letter) + ":", nil
	}
	switch {
	case mountpoint == "" || mountpoint == "*":
		drive, err = unused()
		return drive, "", err
	case strings.HasPrefix(mountpoint, `\\`) && !strings.HasPrefix(mountpoint, `\\?`):
		drive, err = unused()
		return drive, mountpoint[1:], err // WinFsp prefix is \server\share
	case len(mountpoint) == 3 && mountpoint[1] == ':' && mountpoint[2] == '\\':
		return mountpoint[:2], "", nil
	case len(mountpoint) == 2 && mountpoint[1] == ':':
		return mountpoint, "", nil
	}
	return "", "", fmt.Errorf("mountpoint %q must be a drive letter such as Z:, *, or a network share such as \\\\server\\share", mountpoint)
}

func mount(VFS *vfs.VFS, mountpoint string, opt *mountlib.Options) (<-chan error, func() error, string, error) {
	f := VFS.Fs()
	ctx := context.Background()

	mountpoint, sharePrefix, err := resolveMountpoint(mountpoint)
	if err != nil {
		return nil, nil, "", err
	}

	caseInsensitive := f.Features().CaseInsensitive
	if opt.CaseInsensitive.Valid {
		caseInsensitive = opt.CaseInsensitive.Value
	}

	store, err := manifest.Open(ctx, &fsBackend{f: f}, caseInsensitive)
	if err != nil {
		return nil, nil, "", fmt.Errorf("loading ACL manifest: %w", err)
	}
	principal, err := currentPrincipal()
	if err != nil {
		return nil, nil, "", fmt.Errorf("capturing Windows mount identity: %w", err)
	}
	store.SetPrincipal(principal)
	if _, ok := store.Get("/"); !ok {
		store.Set("/", defaultRootSDDL)
	}
	if store.Dirty() {
		if err := store.Flush(ctx); err != nil {
			return nil, nil, "", fmt.Errorf("writing ACL manifest: %w", err)
		}
	}

	adapter := &vfsFS{
		v:        VFS,
		onRename: store.Rename,
		onRemove: store.Delete,
	}
	base, err := gofs.NewOptions(adapter, gofs.WithCaseInsensitive(caseInsensitive))
	if err != nil {
		return nil, nil, "", err
	}
	inner, ok := base.(innerFS)
	if !ok {
		return nil, nil, "", errors.New("unexpected go-winfsp gofs adapter: it does not implement the required behaviours")
	}

	label := opt.VolumeName
	if label == "" {
		label = "rclone"
	}
	a := &aclFS{innerFS: inner, store: store, vfs: adapter, ctx: ctx, label: label}

	options := []winfsp.Option{winfsp.FileSystemName("rclone")}
	switch {
	case sharePrefix != "":
		options = append(options, winfsp.VolumePrefix(sharePrefix))
	case opt.NetworkMode && opt.VolumeName != "":
		options = append(options, winfsp.VolumePrefix(opt.VolumeName))
	}
	if opt.DebugFUSE {
		options = append(options, winfsp.Debug(true))
	}

	fs.Debugf(f, "Mounting with real Windows ACLs on %q", mountpoint)
	mounted, err := winfsp.Mount(a, mountpoint, options...)
	if err != nil {
		return nil, nil, "", fmt.Errorf("mount failed (is WinFsp installed? https://winfsp.dev/rel/): %w", err)
	}

	stopFlush := store.AutoFlush(ctx, flushInterval, func(err error) {
		fs.Errorf(nil, "winfspacl: persisting ACL manifest: %v", err)
	})

	// go-winfsp does not report when the drive is removed from outside,
	// so watch for it.
	errChan := make(chan error, 1)
	stopWatch := make(chan struct{})
	go func() {
		t := time.NewTicker(time.Second)
		defer t.Stop()
		failures := 0
		for {
			select {
			case <-stopWatch:
				return
			case <-t.C:
				if _, err := os.Stat(mountpoint + `\`); err != nil {
					if failures++; failures >= 3 {
						errChan <- errors.New("mountpoint disappeared")
						return
					}
				} else {
					failures = 0
				}
			}
		}
	}()

	unmount := func() error {
		select {
		case <-stopWatch:
		default:
			close(stopWatch)
		}
		mounted.Unmount()
		// Final flush: everything is persisted before unmount returns.
		return stopFlush()
	}
	return errChan, unmount, mountpoint, nil
}
