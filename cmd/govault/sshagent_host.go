package main

import (
	"os"
	"path/filepath"
	"sync"

	"github.com/ch3n4y/govault/internal/vaultcore/sshagent"
)

type sshAgentHost struct {
	path string

	mu  sync.Mutex
	srv *sshagent.Server
}

// sshAgentSocketName is the ssh-agent socket in the user's home directory,
// where a shell profile can export SSH_AUTH_SOCK from one known path
// instead of the buried data directory.
const sshAgentSocketName = ".govault-ssh-agent.sock"

// newSSHAgentHost returns nil where SSH clients do not use a Unix socket
// agent: on Windows, OpenSSH talks to a named pipe. A nil host does nothing.
func newSSHAgentHost(goos, dataDir string) *sshAgentHost {
	if goos == "windows" {
		return nil
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return &sshAgentHost{path: filepath.Join(home, sshAgentSocketName)}
	}
	return &sshAgentHost{path: filepath.Join(dataDir, "ssh-agent.sock")}
}

func (h *sshAgentHost) SocketPath() string { return h.path }

func (h *sshAgentHost) Start(confirm sshagent.ConfirmSign) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.srv != nil {
		return nil
	}
	srv, err := sshagent.Listen(h.path, confirm)
	if err != nil {
		return err
	}
	h.srv = srv
	return nil
}

func (h *sshAgentHost) Stop() {
	if h == nil {
		return
	}
	h.mu.Lock()
	srv := h.srv
	h.srv = nil
	h.mu.Unlock()
	if srv != nil {
		_ = srv.Close()
	}
}

func (h *sshAgentHost) SetKeys(keys []sshagent.Key, followVault bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.srv != nil {
		h.srv.SetKeys(keys, followVault)
	}
}

func (h *sshAgentHost) Clear() {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.srv != nil {
		h.srv.Clear()
	}
}

func (h *sshAgentHost) Lock() {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.srv != nil {
		h.srv.Lock()
	}
}
