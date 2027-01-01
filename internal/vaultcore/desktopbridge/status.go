package desktopbridge

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"github.com/ch3n4y/govault/internal/vaultcore/privatefile"
)

// WriteStatus writes status to path atomically, readable only by its owner.
func WriteStatus(path string, status Status) error {
	raw, err := json.Marshal(status)
	if err != nil {
		return err
	}
	if err := privatefile.MkdirAll(filepath.Dir(path)); err != nil {
		return err
	}
	return privatefile.WriteFile(path, raw)
}

// ReadStatus reads the published status. A missing file is ErrUnavailable.
func ReadStatus(path string) (Status, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return Status{}, ErrUnavailable
	}
	if err != nil {
		return Status{}, err
	}
	var st Status
	if err := json.Unmarshal(raw, &st); err != nil {
		return Status{}, err
	}
	return st, nil
}

// DefaultDataDir is the desktop app's data directory for this user.
func DefaultDataDir(goos string, getenv func(string) string) (string, error) {
	if d := getenv("GOVAULT_DESKTOP_DATA_DIR"); d != "" {
		return filepath.Abs(d)
	}
	switch goos {
	case "darwin":
		home := getenv("HOME")
		if home == "" {
			return "", errors.New("HOME is not set")
		}
		return filepath.Join(home, "Library", "Application Support", "com.ch3n4y.govault"), nil
	case "windows":
		appData := getenv("APPDATA")
		if appData == "" {
			return "", errors.New("APPDATA is not set")
		}
		return filepath.Join(appData, "com.ch3n4y.govault"), nil
	default:
		return "", ErrUnavailable
	}
}
