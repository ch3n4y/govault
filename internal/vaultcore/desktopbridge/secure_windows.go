//go:build windows

package desktopbridge

import (
	"fmt"
	"os"
)

func checkPrivateDir(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("desktopbridge: %s is not a directory", dir)
	}
	return nil
}

func checkPrivateFile(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("desktopbridge: %s is not a regular file", path)
	}
	return nil
}

func checkPrivateSocket(path string) error { return nil }
