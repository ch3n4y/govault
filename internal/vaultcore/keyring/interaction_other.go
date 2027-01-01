//go:build !darwin || ios

package keyring

// nonInteractive runs fn unchanged where the credential store has no
// interactive authorization prompts.
func nonInteractive(fn func() error) error { return fn() }
