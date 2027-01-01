//go:build !darwin

// Command govault-keychain is macOS's keychain helper, which holds GoVault's
// Keychain items so their access lists name a binary whose code never
// changes. Other platforms keep their secrets in their own stores and never
// run it; this stub keeps the package building there.
package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "govault-keychain: macOS only")
	os.Exit(1)
}
