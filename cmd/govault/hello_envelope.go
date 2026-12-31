package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
)

const helloHeaderSize = 53
const helloNonceOffset = helloHeaderSize + 256
const helloPayloadOffset = helloNonceOffset + 12

// Version 3 envelopes seal the 64-byte V1 user key. Version 4 seals the
// encoded user key of either account version, padded to a fixed 256-byte
// payload so the envelope size reveals neither the account version nor
// the key length.
const helloEnvelopeSizeV3 = helloPayloadOffset + 64 + 16
const helloPayloadSizeV4 = 256
const helloEnvelopeSizeV4 = helloPayloadOffset + helloPayloadSizeV4 + 16
const helloEnvelopeSize = helloEnvelopeSizeV4

type helloAccount [sha256.Size]byte

func helloAccountFor(server, accountID string) (helloAccount, error) {
	if server == "" || accountID == "" {
		return helloAccount{}, errors.New("missing Windows Hello account identity")
	}
	h := sha256.New()
	for _, field := range []string{server, accountID} {
		h.Write(binary.BigEndian.AppendUint64(nil, uint64(len(field))))
		h.Write([]byte(field))
	}
	var account helloAccount
	copy(account[:], h.Sum(nil))
	return account, nil
}

func (a helloAccount) header(id []byte) []byte {
	return a.headerVersion(id, 4)
}

func (a helloAccount) headerVersion(id []byte, version byte) []byte {
	size := helloEnvelopeSizeV4
	if version == 3 {
		size = helloEnvelopeSizeV3
	}
	e := make([]byte, size)
	copy(e, "GVWH")
	e[4] = version
	copy(e[5:37], a[:])
	copy(e[37:helloHeaderSize], id)
	return e
}
func (a helloAccount) candidate() ([]byte, error) {
	var id [16]byte
	_, err := rand.Read(id[:])
	return a.header(id[:]), err
}

func passportName(sid, suffix string) string { return sid + "//GoVault//" + suffix }

func (a helloAccount) keyName(e []byte) (string, error) {
	if len(e) < helloHeaderSize || string(e[:4]) != "GVWH" || !bytes.Equal(e[5:37], a[:]) {
		return "", errors.New("invalid Windows Hello enrollment")
	}
	if (e[4] == 3 && len(e) == helloEnvelopeSizeV3) || (e[4] == 4 && len(e) == helloEnvelopeSizeV4) {
		return hex.EncodeToString(a[:8]) + "-" + hex.EncodeToString(e[37:45]), nil
	}
	if (e[4] != 1 && e[4] != 2) || len(e) != helloNonceOffset {
		return "", errors.New("invalid Windows Hello enrollment")
	}
	return "GoVault.Hello.v1." + hex.EncodeToString(a[:]) + "." + hex.EncodeToString(e[37:helloHeaderSize]), nil
}

var errHelloUnwrap = errors.New("Windows Hello unwrap failed")

func sealHello(e, kek, raw []byte) error {
	if len(kek) != 32 {
		return errors.New("invalid Windows Hello seal input")
	}
	var payload []byte
	switch {
	case len(e) == helloEnvelopeSizeV3 && e[4] == 3 && len(raw) == 64:
		payload = raw
	case len(e) == helloEnvelopeSizeV4 && e[4] == 4 && len(raw) >= 64 && len(raw) < helloPayloadSizeV4:
		payload = make([]byte, helloPayloadSizeV4)
		copy(payload, raw)
		pad := byte(helloPayloadSizeV4 - len(raw))
		for i := len(raw); i < helloPayloadSizeV4; i++ {
			payload[i] = pad
		}
		defer clear(payload)
	default:
		return errors.New("invalid Windows Hello seal input")
	}
	block, err := aes.NewCipher(kek)
	if err != nil {
		return err
	}
	g, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	nonce := e[helloNonceOffset:helloPayloadOffset]
	if _, err = rand.Read(nonce); err != nil {
		return err
	}
	g.Seal(e[helloPayloadOffset:helloPayloadOffset], nonce, payload, e[:helloNonceOffset])
	return nil
}
func openHello(e, kek []byte) ([]byte, error) {
	if len(kek) != 32 ||
		!(len(e) == helloEnvelopeSizeV3 && e[4] == 3) &&
			!(len(e) == helloEnvelopeSizeV4 && e[4] == 4) {
		return nil, errHelloUnwrap
	}
	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, errHelloUnwrap
	}
	g, err := cipher.NewGCM(block)
	if err != nil {
		return nil, errHelloUnwrap
	}
	raw, err := g.Open(nil, e[helloNonceOffset:helloPayloadOffset], e[helloPayloadOffset:], e[:helloNonceOffset])
	if err != nil {
		return nil, errHelloUnwrap
	}
	if e[4] == 3 {
		return raw, nil
	}
	defer clear(raw)
	if len(raw) != helloPayloadSizeV4 {
		return nil, errHelloUnwrap
	}
	pad := int(raw[len(raw)-1])
	if pad < 1 || pad > helloPayloadSizeV4-64 {
		return nil, errHelloUnwrap
	}
	for _, b := range raw[len(raw)-pad:] {
		if int(b) != pad {
			return nil, errHelloUnwrap
		}
	}
	return append([]byte(nil), raw[:len(raw)-pad]...), nil
}
