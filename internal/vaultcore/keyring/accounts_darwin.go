//go:build darwin

package keyring

import (
	"bytes"
	"fmt"
)

// Accounts lists the accounts of the items of service in the login Keychain.
// It reads only the items' attributes, never their secrets, so it does not
// ask for the Keychain's password.
func Accounts(service string) ([]string, error) {
	if err := loadKeychain(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	var s cfScope
	defer s.release()
	query := s.dict(
		kc.class, kc.classGenericPassword,
		kc.attrService, s.str(service),
		kc.returnAttributes, kc.booleanTrue,
		kc.matchLimit, kc.matchLimitAll,
	)
	var result uintptr
	err := status(kf.SecItemCopyMatching(query, &result))
	if err == ErrNotFound {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	items := s.keep(result)
	n := kf.CFArrayGetCount(items)
	accounts := make([]string, 0, n)
	for i := range n {
		item := kf.CFArrayGetValueAtIndex(items, i)
		if item == 0 {
			continue
		}
		account := kf.CFDictionaryGetValue(item, kc.attrAccount)
		if account == 0 {
			continue
		}
		var buf [512]byte
		if !kf.CFStringGetCString(account, &buf[0], len(buf), kCFStringEncodingUTF8) {
			continue
		}
		name := buf[:]
		if i := bytes.IndexByte(name, 0); i >= 0 {
			name = name[:i]
		}
		if len(name) > 0 {
			accounts = append(accounts, string(name))
		}
	}
	return accounts, nil
}
