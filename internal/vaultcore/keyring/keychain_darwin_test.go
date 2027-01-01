package keyring

import (
	"errors"
	"testing"
)

func TestAuthorizationRequiredStatuses(t *testing.T) {
	for _, code := range []int32{errSecAuthFailed, errSecInteractionNotAllowed, errSecInteractionRequired, errSecUserCanceled, errSecInvalidOwnerEdit} {
		err := &KeychainError{Status: code}
		if !errors.Is(err, ErrAuthorizationRequired) {
			t.Fatalf("status %d does not match ErrAuthorizationRequired", code)
		}
	}
	if errors.Is(&KeychainError{Status: errSecNoSuchKeychain}, ErrAuthorizationRequired) {
		t.Fatal("missing keychain treated as authorization required")
	}
	if err := NonInteractive(func() error { return ErrAuthorizationRequired }); !errors.Is(err, ErrAuthorizationRequired) {
		t.Fatalf("NonInteractive = %v", err)
	}
}
