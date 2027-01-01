//go:build !darwin

package keyring

// Accounts lists the accounts of the items of service. Only the login
// Keychain addresses items by service and account, so other platforms have
// none to list.
func Accounts(service string) ([]string, error) { return nil, ErrUnavailable }
