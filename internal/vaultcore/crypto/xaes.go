package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"errors"
)

// XAES-256-GCM (https://c2sp.org/XAES-256-GCM) is AES-256-GCM with a
// 24-byte nonce: the first 12 nonce bytes derive a per-message key with a
// CMAC-based KDF under the long-term key, and the last 12 bytes are the
// AES-GCM nonce. Bitwarden V2 user keys use it so nonces can be random
// without the birthday bound of 96-bit GCM nonces.

const (
	xaesKeySize   = 32
	xaesNonceSize = 24
)

var errInvalidXAESInput = errors.New("crypto: invalid XAES-256-GCM input")

func xaesSeal(key, nonce, plaintext, aad []byte) ([]byte, error) {
	gcm, err := xaesGCM(key, nonce)
	if err != nil {
		return nil, err
	}
	return gcm.Seal(nil, nonce[12:], plaintext, aad), nil
}

func xaesOpen(key, nonce, ciphertext, aad []byte) ([]byte, error) {
	gcm, err := xaesGCM(key, nonce)
	if err != nil {
		return nil, err
	}
	return gcm.Open(nil, nonce[12:], ciphertext, aad)
}

func xaesGCM(key, nonce []byte) (cipher.AEAD, error) {
	if len(key) != xaesKeySize || len(nonce) != xaesNonceSize {
		return nil, errInvalidXAESInput
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	// L = AES-256_K(0^128); K1 is the CMAC subkey: L << 1, reduced by
	// x^128 + x^7 + x^2 + x + 1 (0x87) when the top bit was set.
	var l [aes.BlockSize]byte
	block.Encrypt(l[:], l[:])
	var k1 [aes.BlockSize]byte
	carry := byte(0)
	for i := aes.BlockSize - 1; i >= 0; i-- {
		k1[i] = l[i]<<1 | carry
		carry = l[i] >> 7
	}
	if carry != 0 {
		k1[aes.BlockSize-1] ^= 0x87
	}
	// Kx = AES-256_K(M1 xor K1) || AES-256_K(M2 xor K1), where
	// Mi = counter(2 bytes) || 0x58 || 0x00 || nonce[:12].
	var kx [32]byte
	for i := 0; i < 2; i++ {
		var m [aes.BlockSize]byte
		m[1] = byte(i + 1)
		m[2] = 0x58
		copy(m[4:], nonce[:12])
		for j := range m {
			m[j] ^= k1[j]
		}
		block.Encrypt(kx[i*aes.BlockSize:], m[:])
		clear(m[:])
	}
	defer clear(kx[:])
	clear(l[:])
	clear(k1[:])
	derived, err := aes.NewCipher(kx[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(derived)
}
