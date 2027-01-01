//go:build darwin

package main

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/ebitengine/purego"
	"github.com/nsgo-dev/nsgo/core"
	"golang.org/x/sys/unix"

	"github.com/ch3n4y/govault/internal/vaultcore/keyring"
	"github.com/ch3n4y/govault/internal/vaultcore/state"
)

// keychainBrokerBinary is the keychain helper GoVault ships. Its bytes never
// change between releases: the login Keychain's access lists name the helper
// by its code-signing hash (its cdhash), and every GoVault build makes a new
// hash of its own. An item the helper creates therefore stays readable to it
// across updates, without the password prompt a new GoVault build would get.
//
//go:embed assets/keychain-broker/govault-keychain
var keychainBrokerBinary []byte

// brokerCDHash is the helper's code-signing hash, which the items it owns
// name. TestKeychainBrokerIsUnchanged checks the embedded binary still has it.
const brokerCDHash = "e1f8ccc9fe5c983a6a701e85d9da0f24f4aadf7d"

// Add a retired hash here only when deliberately rotating the helper.
// Unknown or damaged executables require explicit recovery.
var previousBrokerCDHashes = []string{}

func verifySignature(ctx context.Context, path, hash string) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, "/usr/bin/codesign", "--verify", "--strict", "-R=cdhash H\""+hash+"\"", path).Run()
}

func checkBrokerBytes(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() != int64(len(keychainBrokerBinary)) || info.Mode().Perm()&0022 != 0 {
		return errors.New("unsafe Keychain helper file")
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	var buf [32768]byte
	for data := keychainBrokerBinary; len(data) > 0; {
		n := min(len(data), len(buf))
		if _, err := io.ReadFull(f, buf[:n]); err != nil || !bytes.Equal(buf[:n], data[:n]) {
			return errors.New("Keychain helper differs from the embedded copy")
		}
		data = data[n:]
	}
	return nil
}

func prepareBroker(ctx context.Context, path string, previous []string) error {
	verify := func(file string) error {
		if err := checkBrokerBytes(file); err != nil {
			return err
		}
		if err := verifySignature(ctx, file, brokerCDHash); err != nil {
			return fmt.Errorf("Keychain helper signature verification failed: %w", err)
		}
		return nil
	}
	info, err := os.Lstat(path)
	if err == nil {
		if !info.Mode().IsRegular() {
			return errors.New("unsafe Keychain helper path")
		}
		if err = verify(path); err == nil {
			return nil
		}
		known := false
		for _, hash := range previous {
			if verifySignature(ctx, path, hash) == nil {
				known = true
				break
			}
		}
		if !known {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return atomicInstall(path, keychainBrokerBinary, 0700, verify)
}

func installKeychainBroker(ctx context.Context, dir string) (*keychainBroker, error) {
	path := filepath.Join(dir, "govault-keychain")
	if err := prepareBroker(ctx, path, previousBrokerCDHashes); err != nil {
		return nil, fmt.Errorf("%w: %w", errBrokerUnavailable, err)
	}
	b := &keychainBroker{path: path}
	b.request = func(req brokerRequest) (brokerResponse, error) {
		resp, err := b.run(ctx, req)
		if err != nil {
			return resp, fmt.Errorf("%w: %w", errBrokerUnavailable, err)
		}
		return resp, nil
	}
	if err := b.ping(); err != nil {
		return nil, err
	}
	return b, nil
}

func (b *keychainBroker) ping() error {
	resp, err := b.request(brokerRequest{Op: "ping"})
	if err != nil {
		return err
	}
	if !resp.OK || resp.Error != "" || resp.Value != "" {
		return errors.New("Keychain helper refused ping")
	}
	return nil
}

// Ask the kernel for the running image's CDHash before sending even the
// first byte. A path replacement between validation and exec cannot receive
// a request. The child is not reaped until after this check.
func checkRunningBroker(pid int, expected string) error {
	const csOpsCDHash = 5
	addr, err := purego.Dlsym(purego.RTLD_DEFAULT, "csops")
	if err != nil {
		return err
	}
	var csops func(int32, uint32, *byte, uintptr) int32
	purego.RegisterFunc(&csops, addr)
	var hash [20]byte
	if csops(int32(pid), csOpsCDHash, &hash[0], uintptr(len(hash))) != 0 || hex.EncodeToString(hash[:]) != expected {
		return errors.New("Keychain helper process identity mismatch")
	}
	return nil
}

func (b *keychainBroker) run(ctx context.Context, req brokerRequest) (brokerResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var resp brokerResponse
	if err := checkBrokerBytes(b.path); err != nil {
		return resp, err
	}
	line, err := json.Marshal(req)
	if err != nil {
		return resp, err
	}
	cmd := exec.CommandContext(ctx, b.path)
	cmd.WaitDelay = time.Second
	cmd.Env = []string{"PATH=/usr/bin:/bin"}
	var out bytes.Buffer
	cmd.Stdout = &out
	in, err := cmd.StdinPipe()
	if err != nil {
		return resp, err
	}
	if err := cmd.Start(); err != nil {
		return resp, err
	}
	if err = checkRunningBroker(cmd.Process.Pid, brokerCDHash); err == nil {
		_, err = in.Write(append(line, '\n'))
	} else {
		cancel()
	}
	in.Close()
	waitErr := cmd.Wait()
	if err != nil {
		return resp, err
	}
	if ctx.Err() != nil {
		return resp, ctx.Err()
	}
	if waitErr != nil {
		return resp, waitErr
	}
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
		return resp, fmt.Errorf("invalid helper response: %w", err)
	}
	return resp, nil
}

// Only an explicitly ad hoc signed development build uses direct access.
// An unrecognized signature, a first install failure and a broken upgrade
// must never select a different credential namespace.
func developmentBuild(ctx context.Context) (bool, error) {
	path, err := os.Executable()
	if err != nil {
		return false, err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/bin/codesign", "-dv", "--verbose=4", path).CombinedOutput()
	if err != nil {
		return false, fmt.Errorf("check GoVault signature: %w", err)
	}
	return strings.Contains(string(out), "\nSignature=adhoc\n"), nil
}

func platformSecrets(ctx context.Context, own core.Secrets, dataDir string) (credentialStores, error) {
	dev, err := developmentBuild(ctx)
	if err != nil {
		return credentialStores{}, err
	}
	if dev {
		return credentialStores{secrets: own, ring: keyring.System}, nil
	}
	dir := filepath.Join(dataDir, "keychain-broker")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return credentialStores{}, err
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0022 != 0 {
		return credentialStores{}, errors.New("unsafe Keychain helper directory")
	}
	// Only one process can own the journal and change the destination.
	lock, err := os.Open(dir)
	if err != nil {
		return credentialStores{}, err
	}
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		lock.Close()
		return credentialStores{}, fmt.Errorf("lock Keychain migration (close other GoVault instances): %w", err)
	}
	stores, err := brokerStores(ctx, own.Service, dir)
	if err != nil {
		lock.Close()
		return credentialStores{}, err
	}
	context.AfterFunc(ctx, func() { lock.Close() })
	return stores, nil
}

func brokerStores(ctx context.Context, service, dir string) (credentialStores, error) {
	journal := filepath.Join(dir, "migration.json")
	_, journalErr := os.Lstat(journal)
	_, helperErr := os.Lstat(filepath.Join(dir, "govault-keychain"))
	b, err := installKeychainBroker(ctx, dir)
	if err != nil {
		if errors.Is(journalErr, os.ErrNotExist) && errors.Is(helperErr, os.ErrNotExist) {
			return credentialStores{}, fmt.Errorf("initialize Keychain helper: %w", err)
		}
		return credentialStores{}, fmt.Errorf("cannot reopen existing Keychain helper storage: %w", err)
	}
	legacy, err := keyring.System()
	if err != nil {
		return credentialStores{}, err
	}
	b.migration, err = openMigration(journal, legacy)
	if err != nil {
		return credentialStores{}, err
	}
	err = migrateKeychainToBroker(keyring.Accounts, b, []string{service, state.LocalUnlockServiceName})
	if errors.Is(err, errBrokerUnavailable) {
		return credentialStores{}, err
	}
	return credentialStores{
		secrets: brokerSecrets{broker: b, service: service},
		ring:    func() (keyring.Store, error) { return brokerKeyring{broker: b}, nil },
		warning: err,
	}, nil
}
