//go:build darwin

package keyring

import (
	"bytes"
	"errors"
	"fmt"
	"sync"
	"unicode/utf16"

	"github.com/ebitengine/purego"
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
			return nil, fmt.Errorf("keyring: invalid Keychain item at index %d", i)
		}
		name, err := accountName(kf.CFDictionaryGetValue(item, kc.attrAccount))
		if err != nil {
			return nil, fmt.Errorf("keyring: account at index %d: %w", i, err)
		}
		accounts = append(accounts, name)
	}
	return accounts, nil
}

// A UTF-16 code unit needs at most three UTF-8 bytes. Check for embedded
// NULs too, since the Keychain query takes a C string.
func accountName(ref uintptr) (string, error) {
	if ref == 0 {
		return "", errors.New("missing account attribute")
	}
	n := cfStringLength()(ref)
	if n <= 0 || n > (int(^uint(0)>>1)-1)/3 {
		return "", errors.New("invalid account length")
	}
	buf := make([]byte, 3*n+1)
	if !kf.CFStringGetCString(ref, &buf[0], len(buf), kCFStringEncodingUTF8) {
		return "", fmt.Errorf("UTF-8 conversion failed (%d UTF-16 units)", n)
	}
	name, _, _ := bytes.Cut(buf, []byte{0})
	for _, r := range string(name) {
		n -= utf16.RuneLen(r)
	}
	if n != 0 {
		return "", errors.New("incomplete UTF-8 conversion")
	}
	return string(name), nil
}

var cfStringLength = sync.OnceValue(func() func(uintptr) int {
	var length func(uintptr) int
	purego.RegisterLibFunc(&length, purego.RTLD_DEFAULT, "CFStringGetLength")
	return length
})
