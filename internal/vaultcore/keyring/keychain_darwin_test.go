package keyring

import (
	"errors"
	"testing"
)

func TestAuthorizationRequiredStatuses(t *testing.T) {
	for _, code := range []int32{errSecInteractionNotAllowed, errSecInteractionRequired} {
		err := &KeychainError{Status: code}
		if !errors.Is(err, ErrAuthorizationRequired) {
			t.Fatalf("status %d does not match ErrAuthorizationRequired", code)
		}
	}
	for _, code := range []int32{errSecKeychainLockedOrAbsent, errSecNoSuchKeychain, errSecNotAvailable} {
		err := &KeychainError{Status: code}
		if !errors.Is(err, ErrTemporarilyUnavailable) {
			t.Fatalf("status %d does not match ErrTemporarilyUnavailable", code)
		}
		if errors.Is(err, ErrAuthorizationRequired) {
			t.Fatalf("temporary status %d treated as authorization required", code)
		}
	}
	for _, code := range []int32{errSecAuthFailed, errSecUserCanceled, errSecInvalidOwnerEdit} {
		err := &KeychainError{Status: code}
		if errors.Is(err, ErrAuthorizationRequired) || errors.Is(err, ErrTemporarilyUnavailable) {
			t.Fatalf("other system status %d classified as skippable: %v", code, err)
		}
		if err.Error() == "" {
			t.Fatalf("status %d has no diagnostic", code)
		}
	}
	if err := NonInteractive(func() error { return ErrAuthorizationRequired }); !errors.Is(err, ErrAuthorizationRequired) {
		t.Fatalf("NonInteractive = %v", err)
	}
}
