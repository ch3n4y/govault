//go:build darwin

// Command govault-keychain holds GoVault's secrets in the macOS login
// Keychain.
//
// macOS binds a Keychain item's access list to the binary that created it by
// that binary's code-signing hash (its cdhash), for ad hoc and for
// certificate-signed code alike: a certificate does not make the grant
// survive the next build. This helper is built once and shipped unchanged, so
// its cdhash never changes and the items it creates stay readable to it
// across every GoVault release, without a password prompt.
//
// GoVault writes this binary beside its data on first launch and runs it
// with one JSON request on standard input, answered with one JSON response on
// standard output. It serves only its parent process, and only when that is
// GoVault signed with GoVault's certificate, so no other program can ask it
// for a secret.
package main

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"github.com/ch3n4y/govault/internal/vaultcore/keyring"
)

// requirement is the code requirement of the only program this serves:
// GoVault, signed with GoVault's signing certificate. Its certificate leaf
// hash is the one in docs/releasing.md and scripts/macos-signing.sh; a build
// signed with any other certificate is refused.
const requirement = `identifier "com.ch3n4y.govault" and certificate leaf = H"25dd03d60c5f43151866fa296a43e60def9733a7"`

// request is one operation: get, set or delete the item of Service and
// Account, or ping. Value is the secret in base64.
type request struct {
	Op      string `json:"op"`
	Service string `json:"service,omitempty"`
	Account string `json:"account,omitempty"`
	Value   string `json:"value,omitempty"`
}

// response answers a request: OK with Value for a get, or Error, one of the
// codes below.
type response struct {
	OK    bool   `json:"ok"`
	Value string `json:"value,omitempty"`
	Error string `json:"error,omitempty"`
}

const (
	errNotFound   = "not-found"
	errDenied     = "denied"
	errBadRequest = "bad-request"
)

func main() {
	if err := parentAllowed(); err != nil {
		fmt.Fprintln(os.Stderr, "govault-keychain:", err)
		os.Exit(1)
	}
	line, err := bufio.NewReader(os.Stdin).ReadBytes('\n')
	if err != nil && len(line) == 0 {
		fmt.Fprintln(os.Stderr, "govault-keychain: no request")
		os.Exit(1)
	}
	out, err := json.Marshal(answer(line))
	if err != nil {
		fmt.Fprintln(os.Stderr, "govault-keychain:", err)
		os.Exit(1)
	}
	os.Stdout.Write(append(out, '\n'))
}

// answer serves one request against the login Keychain.
func answer(line []byte) response {
	var req request
	if err := json.Unmarshal(line, &req); err != nil {
		return response{Error: errBadRequest}
	}
	if req.Op == "ping" {
		return response{OK: true}
	}
	if req.Service == "" || req.Account == "" {
		return response{Error: errBadRequest}
	}
	store, err := keyring.System()
	if err != nil {
		return response{Error: err.Error()}
	}
	return serve(store, req)
}

// serve runs req against store.
func serve(store keyring.Store, req request) response {
	switch req.Op {
	case "get":
		data, err := store.Get(req.Service, req.Account)
		switch {
		case errors.Is(err, keyring.ErrNotFound):
			return response{Error: errNotFound}
		case err != nil:
			return response{Error: err.Error()}
		}
		return response{OK: true, Value: base64.StdEncoding.EncodeToString(data)}
	case "set":
		data, err := base64.StdEncoding.DecodeString(req.Value)
		if err != nil {
			return response{Error: errBadRequest}
		}
		if err := store.Set(req.Service, req.Account, data); err != nil {
			return response{Error: err.Error()}
		}
		return response{OK: true}
	case "delete":
		if err := store.Delete(req.Service, req.Account); err != nil {
			return response{Error: err.Error()}
		}
		return response{OK: true}
	}
	return response{Error: errBadRequest}
}

// parentAllowed reports whether this process's parent is GoVault signed with
// GoVault's certificate, checking the parent's code signature against
// requirement. Any other parent, or none, is refused.
func parentAllowed() error {
	pid := os.Getppid()
	if pid <= 1 {
		return errors.New("no parent process")
	}
	guest, err := guestCodeForPID(pid)
	if err != nil {
		return err
	}
	defer releaseCF(guest)
	req, err := requirementFor(requirement)
	if err != nil {
		return err
	}
	defer releaseCF(req)
	if err := checkValidity(guest, req); err != nil {
		return fmt.Errorf("parent process %d is not GoVault: %w", pid, err)
	}
	return nil
}
