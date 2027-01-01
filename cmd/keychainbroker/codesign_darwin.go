//go:build darwin

package main

import (
	"fmt"
	"runtime"
	"sync"
	"unsafe"

	"github.com/ebitengine/purego"
)

// The Security framework's code-signing checks, through purego: the helper
// asks whether its parent process meets a code requirement.

const (
	kCFStringEncodingUTF8 = 0x08000100
	// kCFNumberSInt32Type is CFNumber's 32-bit integer type.
	kCFNumberSInt32Type = 3
	// guestAttributePID is kSecGuestAttributePid's value: the attribute
	// naming a process by its id.
	guestAttributePID = "pid"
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
	sfOnce sync.Once
	sfErr  error
	sf     secFuncs
	sc     secConsts
)

func loadSecurity() error {
	sfOnce.Do(func() {
		cfLib, err := purego.Dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", purego.RTLD_NOW|purego.RTLD_GLOBAL)
		if err != nil {
			sfErr = err
			return
		}
		secLib, err := purego.Dlopen("/System/Library/Frameworks/Security.framework/Security", purego.RTLD_NOW|purego.RTLD_GLOBAL)
		if err != nil {
			sfErr = err
			return
		}
		purego.RegisterLibFunc(&sf.CFRelease, cfLib, "CFRelease")
		purego.RegisterLibFunc(&sf.CFStringCreateWithCString, cfLib, "CFStringCreateWithCString")
		purego.RegisterLibFunc(&sf.CFDictionaryCreateMutable, cfLib, "CFDictionaryCreateMutable")
		purego.RegisterLibFunc(&sf.CFDictionarySetValue, cfLib, "CFDictionarySetValue")
		purego.RegisterLibFunc(&sf.CFNumberCreate, cfLib, "CFNumberCreate")
		purego.RegisterLibFunc(&sf.SecCodeCopyGuest, secLib, "SecCodeCopyGuestWithAttributes")
		purego.RegisterLibFunc(&sf.SecRequirementCreateWithStr, secLib, "SecRequirementCreateWithString")
		purego.RegisterLibFunc(&sf.SecCodeCheckValidity, secLib, "SecCodeCheckValidity")
		for name, dst := range map[string]*uintptr{
			"kCFTypeDictionaryKeyCallBacks":   &sc.keyCallbacks,
			"kCFTypeDictionaryValueCallBacks": &sc.valueCallbacks,
		} {
			addr, err := purego.Dlsym(cfLib, name)
			if err != nil {
				sfErr = err
				return
			}
			// The dictionary callbacks are the struct the symbol names.
			*dst = addr
		}
	})
	return sfErr
}

// releaseCF releases a Core Foundation object.
func releaseCF(ref uintptr) {
	if ref != 0 && loadSecurity() == nil {
		sf.CFRelease(ref)
	}
}

// guestCodeForPID is the code object of the process pid.
func guestCodeForPID(pid int) (uintptr, error) {
	if err := loadSecurity(); err != nil {
		return 0, err
	}
	pidKey, err := cfString(guestAttributePID)
	if err != nil {
		return 0, err
	}
	defer sf.CFRelease(pidKey)
	attrs := sf.CFDictionaryCreateMutable(0, 1, sc.keyCallbacks, sc.valueCallbacks)
	if attrs == 0 {
		return 0, fmt.Errorf("sec: no dictionary")
	}
	defer sf.CFRelease(attrs)
	pidValue := int32(pid)
	number := sf.CFNumberCreate(0, kCFNumberSInt32Type, unsafe.Pointer(&pidValue))
	if number == 0 {
		return 0, fmt.Errorf("sec: no process id number")
	}
	defer sf.CFRelease(number)
	sf.CFDictionarySetValue(attrs, pidKey, number)
	var code uintptr
	if status := sf.SecCodeCopyGuest(0, attrs, 0, &code); status != 0 {
		return 0, fmt.Errorf("sec: SecCodeCopyGuestWithAttributes: OSStatus %d", status)
	}
	return code, nil
}

// requirementFor parses the code requirement text into a SecRequirement.
func requirementFor(text string) (uintptr, error) {
	if err := loadSecurity(); err != nil {
		return 0, err
	}
	cfText, err := cfString(text)
	if err != nil {
		return 0, err
	}
	defer sf.CFRelease(cfText)
	var req uintptr
	if status := sf.SecRequirementCreateWithStr(cfText, 0, &req); status != 0 {
		return 0, fmt.Errorf("sec: SecRequirementCreateWithString: OSStatus %d", status)
	}
	return req, nil
}

// checkValidity reports whether the code object meets requirement.
func checkValidity(code, req uintptr) error {
	if err := loadSecurity(); err != nil {
		return err
	}
	if status := sf.SecCodeCheckValidity(code, 0, req); status != 0 {
		return fmt.Errorf("OSStatus %d", status)
	}
	return nil
}

// cfString is a CFString of s; the caller releases it.
func cfString(s string) (uintptr, error) {
	if err := loadSecurity(); err != nil {
		return 0, err
	}
	b := append([]byte(s), 0)
	ref := sf.CFStringCreateWithCString(0, &b[0], kCFStringEncodingUTF8)
	runtime.KeepAlive(b)
	if ref == 0 {
		return 0, fmt.Errorf("sec: no string")
	}
	return ref, nil
}
