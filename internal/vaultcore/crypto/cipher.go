package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
)

// EncryptBytes encrypts plaintext under key as raw bytes (content format
// octet stream for COSE keys): type 2 for a legacy key, type 7 for a V2
// COSE key.
func EncryptBytes(plaintext []byte, key *SymmetricKey) (*EncString, error) {
	return EncryptBytesWithFormat(plaintext, key, FormatOctetStream)
}

// EncryptBytesWithFormat is EncryptBytes with an explicit content format,
// which a COSE key records in the protected header. A legacy key always
// produces type 2, which carries no format.
func EncryptBytesWithFormat(plaintext []byte, key *SymmetricKey, format ContentFormat) (*EncString, error) {
	if key == nil {
		return nil, ErrInvalidKeyLength
	}
	switch key.alg {
	case AlgAes256CbcHmac:
		iv := make([]byte, aes.BlockSize)
		if _, err := rand.Read(iv); err != nil {
			return nil, err
		}
		return EncryptBytesWithIV(plaintext, iv, key)
	case AlgXChaCha20Poly1305, AlgXAes256Gcm:
		raw, err := encryptCOSE(plaintext, key, format)
		if err != nil {
			return nil, err
		}
		return &EncString{Type: EncCOSEEncrypt0B64, COSE: raw}, nil
	default:
		// AES-256-GCM keys are envelope content keys; the Bitwarden SDK
		// never encrypts EncStrings with them, and neither do we.
		return nil, ErrWrongKeyType
	}
}

func EncryptBytesWithIV(plaintext, iv []byte, key *SymmetricKey) (*EncString, error) {
	if key == nil {
		return nil, ErrInvalidKeyLength
	}
	if key.alg != AlgAes256CbcHmac {
		return nil, ErrWrongKeyType
	}
	if len(iv) != aes.BlockSize {
		return nil, ErrInvalidIV
	}

	block, err := aes.NewCipher(key.Enc[:])
	if err != nil {
		return nil, err
	}

	padded := pkcs7Pad(plaintext, aes.BlockSize)
	defer ZeroBytes(padded)

	ct := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ct, padded)

	ivCopy := make([]byte, aes.BlockSize)
	copy(ivCopy, iv)

	mac := computeMAC(key.Mac[:], ivCopy, ct)
	return &EncString{
		Type: EncAesCbc256HmacSha256B64,
		IV:   ivCopy,
		CT:   ct,
		MAC:  mac,
	}, nil
}

func EncryptString(plaintext string, key *SymmetricKey) (string, error) {
	pt := []byte(plaintext)
	defer ZeroBytes(pt)
	enc, err := EncryptBytesWithFormat(pt, key, FormatUTF8)
	if err != nil {
		return "", err
	}
	return enc.String(), nil
}

func DecryptBytes(enc *EncString, key *SymmetricKey) ([]byte, error) {
	pt, _, err := DecryptBytesWithFormat(enc, key)
	return pt, err
}

// DecryptBytesWithFormat is DecryptBytes and also returns the content
// format the plaintext was encrypted with: FormatUnspecified for a legacy
// type 2 EncString, which carries none.
func DecryptBytesWithFormat(enc *EncString, key *SymmetricKey) ([]byte, ContentFormat, error) {
	if enc == nil {
		return nil, FormatUnspecified, ErrInvalidEncString
	}
	if key == nil {
		return nil, FormatUnspecified, ErrInvalidKeyLength
	}
	if enc.Type == EncCOSEEncrypt0B64 {
		return decryptCOSE(enc.COSE, key)
	}
	if enc.Type != EncAesCbc256HmacSha256B64 {
		return nil, FormatUnspecified, fmt.Errorf("%w: %d", ErrUnsupportedEncType, enc.Type)
	}
	if key.alg != AlgAes256CbcHmac {
		return nil, FormatUnspecified, ErrWrongKeyType
	}
	pt, err := decryptType2(enc, key)
	return pt, FormatUnspecified, err
}

func decryptType2(enc *EncString, key *SymmetricKey) ([]byte, error) {
	if len(enc.IV) != aes.BlockSize {
		return nil, ErrInvalidIV
	}
	if len(enc.MAC) != sha256.Size {
		return nil, ErrInvalidMAC
	}
	if len(enc.CT) == 0 || len(enc.CT)%aes.BlockSize != 0 {
		return nil, ErrInvalidEncString
	}

	// Verify MAC in constant time before AES decryption to prevent padding-oracle leaks.
	expectedMAC := computeMAC(key.Mac[:], enc.IV, enc.CT)
	if !hmac.Equal(enc.MAC, expectedMAC) {
		return nil, ErrInvalidMAC
	}

	return decryptAESCBC(key.Enc[:], enc.IV, enc.CT)
}

func DecryptString(encStr string, key *SymmetricKey) (string, error) {
	enc, err := ParseEncString(encStr)
	if err != nil {
		return "", err
	}
	pt, err := DecryptBytes(enc, key)
	if err != nil {
		return "", err
	}
	defer ZeroBytes(pt)
	return string(pt), nil
}

// WrapKey encrypts keyToWrap under wrapping, as for a per-item or
// attachment key. A legacy wrapping key encrypts the wrapped key's byte
// encoding (Bytes) as type 2. A COSE wrapping key encrypts the unpadded
// encoding as type 7 and records in the content format whether it is a
// legacy key or a COSE_Key, so UnwrapKey can tell them apart.
func WrapKey(wrapping, keyToWrap *SymmetricKey) (*EncString, error) {
	if wrapping == nil || keyToWrap == nil {
		return nil, ErrInvalidKeyLength
	}
	switch wrapping.alg {
	case AlgAes256CbcHmac:
		raw := keyToWrap.Bytes()
		defer ZeroBytes(raw)
		return EncryptBytesWithFormat(raw, wrapping, FormatLegacyKey)
	case AlgXChaCha20Poly1305, AlgXAes256Gcm:
		if !wrapping.allows(keyOpWrapKey) {
			return nil, ErrKeyOperationNotSupported
		}
		raw := keyToWrap.encodedRaw()
		defer ZeroBytes(raw)
		format := FormatLegacyKey
		if keyToWrap.IsCOSE() {
			format = FormatCOSEKey
		}
		return EncryptBytesWithFormat(raw, wrapping, format)
	default:
		return nil, ErrWrongKeyType
	}
}

// UnwrapKey decrypts a key WrapKey produced. The wrapping key and the
// EncString type must agree: a COSE wrapping key only unwraps type 7, and
// a legacy wrapping key unwraps type 2 (or a type 7 AES-256-CBC-HMAC AEAD
// message, which newer clients may write).
func UnwrapKey(wrapping *SymmetricKey, enc *EncString) (*SymmetricKey, error) {
	if wrapping == nil {
		return nil, ErrInvalidKeyLength
	}
	if enc == nil {
		return nil, ErrInvalidEncString
	}
	if wrapping.IsCOSE() && wrapping.alg != AlgAes256Gcm && !wrapping.allows(keyOpUnwrapKey) {
		return nil, ErrKeyOperationNotSupported
	}
	pt, format, err := DecryptBytesWithFormat(enc, wrapping)
	if err != nil {
		return nil, err
	}
	defer ZeroBytes(pt)
	switch format {
	case FormatUnspecified, FormatLegacyKey:
		// The legacy byte encoding: 64 bytes is a legacy key, more is
		// a padded COSE_Key.
		return SymmetricKeyFromBytes(pt)
	case FormatCOSEKey:
		return SymmetricKeyFromCOSEKey(pt)
	default:
		return nil, ErrInvalidKeyLength
	}
}

func DecryptUserKey(protectedKey string, masterKey [32]byte) (*SymmetricKey, error) {
	enc, err := ParseEncString(protectedKey)
	if err != nil {
		return nil, err
	}

	switch enc.Type {
	case EncAesCbc256HmacSha256B64:
		stretched, err := StretchMasterKey(masterKey)
		if err != nil {
			return nil, err
		}
		defer stretched.Zero()

		raw, err := DecryptBytes(enc, stretched)
		if err != nil {
			return nil, err
		}
		defer ZeroBytes(raw)
		return SymmetricKeyFromBytes(raw)

	case EncAesCbc256B64:
		// Legacy pre-migration vaults protect UserKey with raw masterKey (no stretch, no MAC).
		if len(enc.IV) != aes.BlockSize {
			return nil, ErrInvalidIV
		}
		if len(enc.CT) == 0 || len(enc.CT)%aes.BlockSize != 0 {
			return nil, ErrInvalidEncString
		}
		raw, err := decryptAESCBC(masterKey[:], enc.IV, enc.CT)
		if err != nil {
			return nil, err
		}
		defer ZeroBytes(raw)
		return SymmetricKeyFromBytes(raw)

	default:
		return nil, fmt.Errorf("%w: %d", ErrUnsupportedEncType, enc.Type)
	}
}

func computeMAC(macKey, iv, ct []byte) []byte {
	h := hmac.New(sha256.New, macKey)
	h.Write(iv)
	h.Write(ct)
	return h.Sum(nil)
}

func decryptAESCBC(encKey, iv, ct []byte) ([]byte, error) {
	block, err := aes.NewCipher(encKey)
	if err != nil {
		return nil, err
	}
	buf := make([]byte, len(ct))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(buf, ct)

	pt, err := pkcs7Unpad(buf, aes.BlockSize)
	if err != nil {
		ZeroBytes(buf)
		return nil, err
	}
	out := make([]byte, len(pt))
	copy(out, pt)
	ZeroBytes(buf)
	return out, nil
}

func pkcs7Pad(data []byte, blockSize int) []byte {
	padLen := blockSize - (len(data) % blockSize)
	out := make([]byte, len(data)+padLen)
	copy(out, data)
	for i := len(data); i < len(out); i++ {
		out[i] = byte(padLen)
	}
	return out
}

func pkcs7Unpad(data []byte, blockSize int) ([]byte, error) {
	if len(data) == 0 || len(data)%blockSize != 0 {
		return nil, ErrInvalidPadding
	}
	padLen := int(data[len(data)-1])
	if padLen == 0 || padLen > blockSize || padLen > len(data) {
		return nil, ErrInvalidPadding
	}
	for i := len(data) - padLen; i < len(data); i++ {
		if data[i] != byte(padLen) {
			return nil, ErrInvalidPadding
		}
	}
	return data[:len(data)-padLen], nil
}
