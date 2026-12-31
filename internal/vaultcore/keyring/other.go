//go:build !darwin && !windows

package keyring

func system() (Store, error) { return nil, ErrUnavailable }
