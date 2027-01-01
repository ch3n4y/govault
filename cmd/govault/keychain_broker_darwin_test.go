//go:build darwin

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The helper GoVault ships must keep its code-signing hash: the login
// Keychain's access lists name it, so a helper built differently would ask
// for the password again. A change to cmd/keychainbroker that needs a new
// helper needs one more round of prompts, which is why this test fails
// first.
func TestKeychainBrokerIsUnchanged(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "govault-keychain")
	if err := os.WriteFile(path, keychainBrokerBinary, 0o700); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("/usr/bin/codesign", "--display", "--verbose=4", path).CombinedOutput()
	if err != nil {
		t.Fatalf("codesign: %v: %s", err, out)
	}
	var cdhash string
	for line := range strings.SplitSeq(string(out), "\n") {
		if h, ok := strings.CutPrefix(strings.TrimSpace(line), "CDHash="); ok {
			cdhash = h
		}
	}
	if cdhash != brokerCDHash {
		t.Fatalf("the helper's cdhash is %s, not %s: rebuilding the helper makes every Keychain item prompt again", cdhash, brokerCDHash)
	}
}
