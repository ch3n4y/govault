//go:build !dev

package main

// demoMode is always false in release builds: the demo sample vault and
// its -demo flag exist only in dev builds (`-tags dev`).
func demoMode() bool { return false }
