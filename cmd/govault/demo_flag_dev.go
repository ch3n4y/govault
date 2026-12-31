//go:build dev

package main

import "flag"

// The demo sample vault exists only in dev builds (`-tags dev`); release
// builds carry neither the flag nor the demo package.
var demoFlag = flag.Bool("demo", false, "run with an in-memory sample vault")

func demoMode() bool { return *demoFlag }
