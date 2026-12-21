//go:build !windows

package bwarchive

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// renameNoReplace moves oldpath to newpath, failing with an error matching
// fs.ErrExist if newpath exists. os.Rename would replace it. A hard link
// claims newpath atomically; on file systems without hard links (FAT, exFAT),
// newpath is claimed by creating it exclusively, then replaced. The directory
// is then synced, so that newpath survives a power loss.
func renameNoReplace(oldpath, newpath string) error {
	err := os.Link(oldpath, newpath)
	if err == nil {
		os.Remove(oldpath) // the archive is in place; a leftover copy is harmless
		return syncDir(newpath)
	}
	if errors.Is(err, fs.ErrExist) {
		return err
	}
	f, err := os.OpenFile(newpath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	f.Close()
	if err := os.Rename(oldpath, newpath); err != nil {
		os.Remove(newpath) // the empty file created above
		return err
	}
	return syncDir(newpath)
}

// syncDir flushes the directory holding path. File systems that cannot sync a
// directory (some network and FUSE ones) are not an error.
func syncDir(path string) error {
	d, err := os.Open(filepath.Dir(path))
	if err == nil {
		err = d.Sync()
		d.Close()
	}
	if err != nil && !errors.Is(err, syscall.EINVAL) && !errors.Is(err, errors.ErrUnsupported) {
		return fmt.Errorf("%s is written, but syncing its directory failed: %w", path, err)
	}
	return nil
}
