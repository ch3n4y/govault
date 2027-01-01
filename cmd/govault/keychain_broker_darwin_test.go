//go:build darwin

package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The helper GoVault ships must keep its code-signing hash: the login
// Keychain's access lists name it, so a helper built differently would ask
// for the password again. A change to cmd/keychainbroker that needs a new
// helper needs one more round of prompts, which is why this test fails
// first.
func TestKeychainBrokerIsUnchanged(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "govault-keychain")
	if err := os.WriteFile(path, keychainBrokerBinary, 0o700); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("/usr/bin/codesign", "--display", "--verbose=4", path).CombinedOutput()
	if err != nil {
		t.Fatalf("codesign: %v: %s", err, out)
	}
	var cdhash string
	for line := range strings.SplitSeq(string(out), "\n") {
		if h, ok := strings.CutPrefix(strings.TrimSpace(line), "CDHash="); ok {
			cdhash = h
		}
	}
	if cdhash != brokerCDHash {
		t.Fatalf("the helper's cdhash is %s, not %s: rebuilding the helper makes every Keychain item prompt again", cdhash, brokerCDHash)
	}
}

func TestBrokerRequiresPositivePing(t *testing.T) {
	for _, resp := range []brokerResponse{{}, {Error: "denied"}, {OK: true, Error: "bad"}, {OK: true, Value: "unexpected"}, {OK: true}} {
		b := keychainBroker{request: func(brokerRequest) (brokerResponse, error) { return resp, nil }}
		if (b.ping() == nil) != (resp == (brokerResponse{OK: true})) {
			t.Fatalf("wrong ping result: %+v", resp)
		}
	}
}

func TestBrokerRejectsTamperingAndSymlink(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	path := filepath.Join(dir, "govault-keychain")
	if err := prepareBroker(ctx, path, nil); err != nil {
		t.Fatal(err)
	}
	if err := verifySignature(ctx, path, strings.Repeat("0", 40)); err == nil {
		t.Fatal("wrong CDHash accepted")
	}
	if err := os.Symlink(path, path+".link"); err != nil {
		t.Fatal(err)
	}
	if err := prepareBroker(ctx, path+".link", nil); err == nil {
		t.Fatal("accepted symlink")
	}
	b := keychainBroker{path: path}
	bad := append([]byte(nil), keychainBrokerBinary...)
	bad[2048] ^= 1
	if err := os.WriteFile(path, bad, 0700); err != nil {
		t.Fatal(err)
	}
	if err := prepareBroker(ctx, path, nil); err == nil {
		t.Fatal("reused damaged helper")
	}
	if _, err := b.run(ctx, brokerRequest{Op: "ping"}); err == nil || !strings.Contains(err.Error(), "differs") {
		t.Fatalf("post-install substitution: %v", err)
	}
	if err := atomicInstall(path, keychainBrokerBinary, 0700, func(string) error { return errors.New("reject") }); err == nil {
		t.Fatal("verification error ignored")
	}
	if data, err := os.ReadFile(path); err != nil || data[2048] != bad[2048] {
		t.Fatal("failed upgrade replaced the old helper")
	}
}

func TestBrokerRotationAndCancellation(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "govault-keychain")
	if err := prepareBroker(ctx, path, nil); err != nil {
		t.Fatal(err)
	}
	// Give a test copy a different valid ad hoc identity.
	if out, err := exec.Command("/usr/bin/codesign", "--force", "--sign", "-", "-i", "govault.previous", path).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	out, err := exec.Command("/usr/bin/codesign", "-dv", "--verbose=4", path).CombinedOutput()
	if err != nil {
		t.Fatal(err)
	}
	_, rest, ok := strings.Cut(string(out), "\nCDHash=")
	hash, _, _ := strings.Cut(rest, "\n")
	if !ok || hash == brokerCDHash {
		t.Fatal("expected another CDHash")
	}
	if err := prepareBroker(ctx, path, nil); err == nil {
		t.Fatal("accepted unknown helper")
	}
	if err := prepareBroker(ctx, path, []string{hash}); err != nil {
		t.Fatal(err)
	}
	if err := checkBrokerBytes(path); err != nil {
		t.Fatal(err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := (&keychainBroker{path: path}).run(cancelled, brokerRequest{Op: "ping"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel: %v", err)
	}
	if err := checkRunningBroker(os.Getpid(), brokerCDHash); err == nil {
		t.Fatal("test runner identified as helper")
	}
}

// Also exercised locally with a test executable signed as GoVault. This
// performs only ping, never opening or modifying any Keychain items.
func TestBrokerParentIdentity(t *testing.T) {
	dev, err := developmentBuild(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	_, err = installKeychainBroker(t.Context(), dir)
	if dev {
		if err == nil {
			t.Fatal("ad hoc parent accepted")
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
}

func TestExistingBrokerFailureNeverReturnsLegacyStores(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "migration.json"), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "govault-keychain"), []byte("damaged"), 0700); err != nil {
		t.Fatal(err)
	}
	stores, err := brokerStores(t.Context(), "s", dir)
	if !errors.Is(err, errBrokerUnavailable) || stores.secrets != nil || stores.ring != nil {
		t.Fatalf("did not fail closed: %v", err)
	}
}
