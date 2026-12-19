//go:build !windows

package bwarchive

import (
	"errors"
	"io/fs"
	"os"
)

// renameNoReplace moves oldpath to newpath, failing with an error matching
// fs.ErrExist if newpath exists. os.Rename would replace it. A hard link
// claims newpath atomically; on file systems without hard links (FAT, exFAT),
// newpath is claimed by creating it exclusively, then replaced.
func renameNoReplace(oldpath, newpath string) error {
	err := os.Link(oldpath, newpath)
	if err == nil {
		os.Remove(oldpath) // the archive is in place; a leftover copy is harmless
		return nil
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
	return nil
}
