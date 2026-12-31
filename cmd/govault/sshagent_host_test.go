package main

import (
	"path/filepath"
	"testing"
)

func TestSSHAgentHostUnavailableOnWindows(t *testing.T) {
	h := newSSHAgentHost("windows", t.TempDir())
	if h != nil {
		t.Fatal("Windows got a Unix socket ssh-agent host")
	}
	h.Clear()
	h.Stop()
	if newSSHAgentHost("linux", t.TempDir()) == nil {
		t.Fatal("Linux lost its ssh-agent host")
	}
}

// macOS and Linux keep the agent socket in the home directory, where one
// export in a shell profile reaches it. os.UserHomeDir reads HOME on Unix
// and USERPROFILE on Windows, so the test sets both to stay cross-platform.
func TestSSHAgentSocketPathInHome(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	want := filepath.Join(home, ".govault-ssh-agent.sock")
	for _, goos := range []string{"darwin", "linux"} {
		h := newSSHAgentHost(goos, t.TempDir())
		if h == nil {
			t.Fatalf("%s lost its ssh-agent host", goos)
		}
		if h.SocketPath() != want {
			t.Fatalf("%s socket = %q, want %q", goos, h.SocketPath(), want)
		}
	}
}

// Without a home directory the socket falls back to the data directory.
func TestSSHAgentSocketPathWithoutHome(t *testing.T) {
	t.Setenv("HOME", "")
	t.Setenv("USERPROFILE", "")
	dataDir := t.TempDir()
	if got, want := newSSHAgentHost("linux", dataDir).SocketPath(), filepath.Join(dataDir, "ssh-agent.sock"); got != want {
		t.Fatalf("socket = %q, want %q", got, want)
	}
}
