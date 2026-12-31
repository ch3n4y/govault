package crypto

import (
	"crypto/aes"
	"crypto/sha256"
	"fmt"
)

const encBufferHeader = 1 + aes.BlockSize + sha256.Size

// EncryptBuffer encrypts plain into the Bitwarden binary EncArrayBuffer
// layout: type 2 || IV || HMAC-SHA256(IV || ciphertext) || ciphertext for
// a legacy key, and 0x07 || COSE_Encrypt0 for a V2 COSE key.
func EncryptBuffer(plain []byte, key *SymmetricKey) ([]byte, error) {
	enc, err := EncryptBytes(plain, key)
	if err != nil {
		return nil, err
	}
	if enc.Type == EncCOSEEncrypt0B64 {
		out := make([]byte, 0, 1+len(enc.COSE))
		out = append(out, byte(EncCOSEEncrypt0B64))
		return append(out, enc.COSE...), nil
	}
	out := make([]byte, 0, encBufferHeader+len(enc.CT))
	out = append(out, byte(EncAesCbc256HmacSha256B64))
	out = append(out, enc.IV...)
	out = append(out, enc.MAC...)
	return append(out, enc.CT...), nil
}

// DecryptBuffer decrypts a binary EncArrayBuffer. The authenticated
// type 2 and the COSE type 7 are accepted; the unauthenticated legacy
// type 0 is rejected.
func DecryptBuffer(buf []byte, key *SymmetricKey) ([]byte, error) {
	if len(buf) == 0 {
		return nil, ErrInvalidEncString
	}
	switch t := EncType(buf[0]); t {
	case EncCOSEEncrypt0B64:
		if len(buf) == 1 {
			return nil, ErrInvalidEncString
		}
		return DecryptBytes(&EncString{Type: t, COSE: buf[1:]}, key)
	case EncAesCbc256HmacSha256B64:
		if len(buf) <= encBufferHeader {
			return nil, ErrInvalidEncString
		}
		return DecryptBytes(&EncString{
			Type: EncAesCbc256HmacSha256B64,
			IV:   buf[1 : 1+aes.BlockSize],
			MAC:  buf[1+aes.BlockSize : encBufferHeader],
			CT:   buf[encBufferHeader:],
		}, key)
	default:
		return nil, fmt.Errorf("%w: %d", ErrUnsupportedEncType, t)
	}
}
