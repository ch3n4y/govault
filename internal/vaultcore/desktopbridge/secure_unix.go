//go:build !windows

package desktopbridge

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// checkPrivateDir requires dir to be a real directory owned by this user
// and inaccessible to everyone else.
func checkPrivateDir(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("desktopbridge: %s is not a directory", dir)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("desktopbridge: cannot read the owner of %s", dir)
	}
	if int(st.Uid) != os.Getuid() {
		return fmt.Errorf("desktopbridge: %s belongs to user %d, not %d", dir, st.Uid, os.Getuid())
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("desktopbridge: %s is writable by other users (%o)", dir, fi.Mode().Perm())
	}
	return nil
}

// checkPrivateFile requires path to be a regular file (not a symlink)
// owned by this user and readable only by this user.
func checkPrivateFile(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("desktopbridge: %s is not a regular file", path)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("desktopbridge: cannot read the owner of %s", path)
	}
	if int(st.Uid) != os.Getuid() {
		return fmt.Errorf("desktopbridge: %s belongs to user %d, not %d", path, st.Uid, os.Getuid())
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("desktopbridge: %s is accessible by other users (%o)", path, fi.Mode().Perm())
	}
	return nil
}

func checkPrivateSocket(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("desktopbridge: %s is not a socket", path)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("desktopbridge: cannot read the owner of %s", path)
	}
	if int(st.Uid) != os.Getuid() {
		return fmt.Errorf("desktopbridge: %s belongs to user %d, not %d", path, st.Uid, os.Getuid())
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("desktopbridge: %s is accessible by other users (%o)", path, fi.Mode().Perm())
	}
	return nil
}

var errNotRegular = errors.New("desktopbridge: not a regular file")
