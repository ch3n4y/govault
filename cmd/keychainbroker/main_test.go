//go:build darwin

package main

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/ch3n4y/govault/internal/vaultcore/keyring"
)

// serve keeps, returns and deletes an item in the store it was given.
func TestServeKeepsSecrets(t *testing.T) {
	store := keyring.NewMemory()
	secret := base64.StdEncoding.EncodeToString([]byte("s3cret"))

	if resp := serve(store, request{Op: "set", Service: "svc", Account: "acct", Value: secret}); !resp.OK {
		t.Fatalf("set: %+v", resp)
	}
	resp := serve(store, request{Op: "get", Service: "svc", Account: "acct"})
	if !resp.OK || resp.Value != secret {
		t.Fatalf("get = %+v, want value %q", resp, secret)
	}
	if resp := serve(store, request{Op: "delete", Service: "svc", Account: "acct"}); !resp.OK {
		t.Fatalf("delete: %+v", resp)
	}
	if resp := serve(store, request{Op: "get", Service: "svc", Account: "acct"}); resp.OK || resp.Error != errNotFound {
		t.Fatalf("get after delete = %+v, want %s", resp, errNotFound)
	}
}

// A request that is not JSON, names no item or carries no base64 value is
// refused, and ping answers without touching the Keychain.
func TestAnswerRejectsBadRequests(t *testing.T) {
	for _, tc := range []struct {
		name string
		line string
		want string
	}{
		{"not json", "not json", errBadRequest},
		{"no item", `{"op":"get"}`, errBadRequest},
		{"no account", `{"op":"set","service":"svc"}`, errBadRequest},
		{"bad base64", `{"op":"set","service":"svc","account":"acct","value":"!!!"}`, errBadRequest},
		{"unknown op", `{"op":"list","service":"svc","account":"acct"}`, errBadRequest},
	} {
		if resp := answer([]byte(tc.line)); resp.OK || resp.Error != tc.want {
			t.Errorf("%s: answer = %+v, want error %q", tc.name, resp, tc.want)
		}
	}
	if resp := answer([]byte(`{"op":"ping"}`)); !resp.OK {
		t.Errorf("ping = %+v, want OK", resp)
	}
}

// The helper serves GoVault signed with GoVault's certificate and nothing
// else.
func TestRequirementNamesGoVaultCertificate(t *testing.T) {
	const leaf = `certificate leaf = H"25dd03d60c5f43151866fa296a43e60def9733a7"`
	if !strings.HasPrefix(requirement, `identifier "com.ch3n4y.govault" and `) || !strings.Contains(requirement, leaf) {
		t.Fatalf("requirement = %s", requirement)
	}
}
