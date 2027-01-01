package keyring

import (
	"strings"
	"testing"
)

func TestKeychainAccountName(t *testing.T) {
	if err := loadKeychain(); err != nil {
		t.Fatal(err)
	}
	var s cfScope
	defer s.release()
	for _, name := range []string{strings.Repeat("x", 512), "twofactor_remember:https://" + strings.Repeat("長🔐", 500) + "|test@example.com"} {
		got, err := accountName(s.str(name))
		if err != nil || got != name {
			t.Fatalf("conversion of %d bytes: got %d, %v", len(name), len(got), err)
		}
	}
	for _, ref := range []uintptr{0, s.str("")} {
		if _, err := accountName(ref); err == nil {
			t.Fatal("missing attribute skipped")
		}
	}
}
