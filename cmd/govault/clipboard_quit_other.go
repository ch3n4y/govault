//go:build !windows

package main

// clearClipboardIfOwned has nothing to do here: macOS clears through the
// concealed clipboard. A clipboard manager that copied the secret keeps
// its own copy, which GoVault cannot reach.
var clearClipboardIfOwned = func(string) {}
