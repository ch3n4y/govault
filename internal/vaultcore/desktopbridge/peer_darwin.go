//go:build darwin

package desktopbridge

import (
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"unsafe"

	"github.com/ebitengine/purego"
	"golang.org/x/sys/unix"
)

const (
	kCFStringEncodingUTF8 = 0x08000100
	kCFNumberSInt32Type   = 3
	guestAttributePID     = "pid"
)

type secFuncs struct {
	CFRelease                   func(uintptr)
	CFStringCreateWithCString   func(alloc uintptr, s *byte, encoding uint32) uintptr
	CFDictionaryCreateMutable   func(alloc uintptr, capacity int, keyCB, valueCB uintptr) uintptr
	CFDictionarySetValue        func(dict, key, value uintptr)
	CFNumberCreate              func(alloc uintptr, theType int, valuePtr unsafe.Pointer) uintptr
	SecCodeCopyGuest            func(host, attrs uintptr, flags uint32, code *uintptr) int32
	SecRequirementCreateWithStr func(text uintptr, flags uint32, req *uintptr) int32
	SecCodeCheckValidity        func(code uintptr, flags uint32, req uintptr) int32
}

type secConsts struct {
	keyCallbacks, valueCallbacks uintptr
}

var (
	secOnce sync.Once
	secErr  error
	secF    secFuncs
	secC    secConsts
)

func loadSecurity() error {
	secOnce.Do(func() {
		cfLib, err := purego.Dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", purego.RTLD_NOW|purego.RTLD_GLOBAL)
		if err != nil {
			secErr = err
			return
		}
		secLib, err := purego.Dlopen("/System/Library/Frameworks/Security.framework/Security", purego.RTLD_NOW|purego.RTLD_GLOBAL)
		if err != nil {
			secErr = err
			return
		}
		purego.RegisterLibFunc(&secF.CFRelease, cfLib, "CFRelease")
		purego.RegisterLibFunc(&secF.CFStringCreateWithCString, cfLib, "CFStringCreateWithCString")
		purego.RegisterLibFunc(&secF.CFDictionaryCreateMutable, cfLib, "CFDictionaryCreateMutable")
		purego.RegisterLibFunc(&secF.CFDictionarySetValue, cfLib, "CFDictionarySetValue")
		purego.RegisterLibFunc(&secF.CFNumberCreate, cfLib, "CFNumberCreate")
		purego.RegisterLibFunc(&secF.SecCodeCopyGuest, secLib, "SecCodeCopyGuestWithAttributes")
		purego.RegisterLibFunc(&secF.SecRequirementCreateWithStr, secLib, "SecRequirementCreateWithString")
		purego.RegisterLibFunc(&secF.SecCodeCheckValidity, secLib, "SecCodeCheckValidity")
		for name, dst := range map[string]*uintptr{
			"kCFTypeDictionaryKeyCallBacks":   &secC.keyCallbacks,
			"kCFTypeDictionaryValueCallBacks": &secC.valueCallbacks,
		} {
			addr, err := purego.Dlsym(cfLib, name)
			if err != nil {
				secErr = err
				return
			}
			*dst = addr
		}
	})
	return secErr
}

func cfString(s string) (uintptr, error) {
	if err := loadSecurity(); err != nil {
		return 0, err
	}
	b := append([]byte(s), 0)
	ref := secF.CFStringCreateWithCString(0, &b[0], kCFStringEncodingUTF8)
	runtime.KeepAlive(b)
	if ref == 0 {
		return 0, errors.New("sec: no string")
	}
	return ref, nil
}

func guestCodeForPID(pid int) (uintptr, error) {
	if err := loadSecurity(); err != nil {
		return 0, err
	}
	pidKey, err := cfString(guestAttributePID)
	if err != nil {
		return 0, err
	}
	defer secF.CFRelease(pidKey)
	attrs := secF.CFDictionaryCreateMutable(0, 1, secC.keyCallbacks, secC.valueCallbacks)
	if attrs == 0 {
		return 0, errors.New("sec: no dictionary")
	}
	defer secF.CFRelease(attrs)
	pidValue := int32(pid)
	number := secF.CFNumberCreate(0, kCFNumberSInt32Type, unsafe.Pointer(&pidValue))
	if number == 0 {
		return 0, errors.New("sec: no process id number")
	}
	defer secF.CFRelease(number)
	secF.CFDictionarySetValue(attrs, pidKey, number)
	var code uintptr
	if status := secF.SecCodeCopyGuest(0, attrs, 0, &code); status != 0 {
		return 0, fmt.Errorf("sec: SecCodeCopyGuestWithAttributes: OSStatus %d", status)
	}
	return code, nil
}

func checkRequirement(pid int, text string) error {
	code, err := guestCodeForPID(pid)
	if err != nil {
		return err
	}
	defer secF.CFRelease(code)
	return checkRequirementCode(code, pid, text)
}

func checkRequirementCode(code uintptr, pid int, text string) error {
	cfText, err := cfString(text)
	if err != nil {
		return err
	}
	defer secF.CFRelease(cfText)
	var req uintptr
	if status := secF.SecRequirementCreateWithStr(cfText, 0, &req); status != 0 {
		return fmt.Errorf("sec: SecRequirementCreateWithString: OSStatus %d", status)
	}
	defer secF.CFRelease(req)
	if status := secF.SecCodeCheckValidity(code, 0, req); status != 0 {
		return fmt.Errorf("sec: process %d does not meet %s: OSStatus %d", pid, text, status)
	}
	return nil
}

// boundPeer is the identity of one connected peer, resolved once when the
// connection is accepted and kept for the connection's lifetime. Later
// requests are checked against this same code object, so a recycled PID
// cannot inherit the connection's authorization.
type boundPeer struct {
	uid  uint32
	pid  int
	code uintptr
}

func newBoundPeer(fd int) (*boundPeer, error) {
	uid, pid, err := peerIdentity(fd)
	if err != nil {
		return nil, err
	}
	code, err := guestCodeForPID(pid)
	if err != nil {
		return nil, err
	}
	return &boundPeer{uid: uid, pid: pid, code: code}, nil
}

func (p *boundPeer) close() {
	if p != nil && p.code != 0 {
		secF.CFRelease(p.code)
		p.code = 0
	}
}

func (p *boundPeer) verifySameUser() error {
	if p.uid != uint32(os.Getuid()) {
		return fmt.Errorf("%w: peer user %d", ErrDenied, p.uid)
	}
	return nil
}

func (p *boundPeer) verifySigned(identifier string) error {
	if err := p.verifySameUser(); err != nil {
		return err
	}
	leaf, err := ownLeafHash()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrDenied, err)
	}
	if err := checkRequirementCode(p.code, p.pid, requirementForPeer(identifier, leaf)); err != nil {
		return fmt.Errorf("%w: %v", ErrDenied, err)
	}
	return nil
}

func (p *boundPeer) verifySignedAs(fd int, identifier string) error {
	if err := p.verifySameUser(); err != nil {
		return err
	}
	leaf, err := ownLeafHash()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrDenied, err)
	}
	if err := checkRequirement(p.pid, requirementForPeer(identifier, leaf)); err != nil {
		return fmt.Errorf("%w: %v", ErrDenied, err)
	}
	return nil
}

// peerIdentity returns the peer's uid and pid on a connected Unix socket.
func peerIdentity(fd int) (uid uint32, pid int, err error) {
	cred, err := unix.GetsockoptXucred(fd, unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	if err != nil {
		return 0, 0, err
	}
	pid, err = unix.GetsockoptInt(fd, unix.SOL_LOCAL, unix.LOCAL_PEERPID)
	if err != nil {
		return 0, 0, err
	}
	return cred.Uid, pid, nil
}

// ownLeafHash reads the SHA-1 of the certificate that signed this
// executable, from its designated requirement. Ad-hoc code has none.
func ownLeafHash() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	out, err := exec.Command("/usr/bin/codesign", "-d", "-r", "-", exe).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("codesign: %s", strings.TrimSpace(string(out)))
	}
	const prefix = `certificate leaf = H"`
	text := string(out)
	i := strings.Index(text, prefix)
	if i < 0 {
		return "", errors.New("executable has no signing certificate")
	}
	rest := text[i+len(prefix):]
	j := strings.IndexByte(rest, '"')
	if j <= 0 {
		return "", errors.New("executable has no signing certificate")
	}
	hash := strings.ToLower(rest[:j])
	if _, err := hex.DecodeString(hash); err != nil || len(hash) != sha1.Size*2 {
		return "", errors.New("invalid certificate hash")
	}
	return hash, nil
}

func requirementForPeer(identifier, leaf string) string {
	return `identifier "` + identifier + `" and certificate leaf = H"` + leaf + `"`
}

// VerifyClientPeer accepts only the same user's gv signed with the same
// certificate as this app.
func VerifyClientPeer(fd int) error {
	p, err := newBoundPeer(fd)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrDenied, err)
	}
	defer p.close()
	return p.verifySigned("com.ch3n4y.govault.gv")
}

// VerifyServerPeer accepts only the same user's GoVault app signed with the
// same certificate as this gv.
func VerifyServerPeer(fd int) error {
	p, err := newBoundPeer(fd)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrDenied, err)
	}
	defer p.close()
	return p.verifySigned("com.ch3n4y.govault")
}

// SameUserPeer checks only that the peer runs as the same user, for
// non-secret status requests.
func SameUserPeer(fd int) error {
	uid, _, err := peerIdentity(fd)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrDenied, err)
	}
	if uid != uint32(os.Getuid()) {
		return fmt.Errorf("%w: peer user %d", ErrDenied, uid)
	}
	return nil
}
