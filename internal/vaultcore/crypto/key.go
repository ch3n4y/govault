package crypto

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"slices"
	"sort"
)

// SymmetricKeyAlgorithm identifies the cipher a SymmetricKey is used with.
// Aes256CbcHmac is the V1 user key (and per-item, attachment, organization,
// and device keys). XAes256Gcm is the V2 user key; XChaCha20Poly1305 is the
// earlier COSE user key still found in existing vaults. Aes256Gcm keys only
// appear as content-encryption keys inside envelopes; they never encrypt
// EncStrings directly.
type SymmetricKeyAlgorithm int

const (
	AlgAes256CbcHmac SymmetricKeyAlgorithm = iota
	AlgXChaCha20Poly1305
	AlgXAes256Gcm
	AlgAes256Gcm
)

// KeyIDSize is the length of a COSE key ID.
const KeyIDSize = 16

// COSE key operations (IANA COSE Key Operations registry).
const (
	keyOpSign      = 1
	keyOpVerify    = 2
	keyOpEncrypt   = 3
	keyOpDecrypt   = 4
	keyOpWrapKey   = 5
	keyOpUnwrapKey = 6
)

// defaultKeyOps is the operation set of a newly made COSE symmetric key,
// in the order the Bitwarden SDK writes it.
var defaultKeyOps = []int{keyOpDecrypt, keyOpEncrypt, keyOpWrapKey, keyOpUnwrapKey}

// SymmetricKey is a symmetric encryption key. For AlgAes256CbcHmac, Enc and
// Mac are the two halves of the 64-byte composite key. For the COSE
// algorithms, Enc holds the 32-byte key and Mac is unused; the key also
// carries the key ID and key operations from its COSE_Key form.
type SymmetricKey struct {
	Enc [32]byte
	Mac [32]byte

	alg   SymmetricKeyAlgorithm
	keyID [KeyIDSize]byte
	ops   []int // nil means defaultKeyOps
}

func (k *SymmetricKey) Zero() {
	if k == nil {
		return
	}
	clear(k.Enc[:])
	clear(k.Mac[:])
	clear(k.keyID[:])
	k.ops = nil
}

// Algorithm returns the cipher this key is used with.
func (k *SymmetricKey) Algorithm() SymmetricKeyAlgorithm {
	if k == nil {
		return AlgAes256CbcHmac
	}
	return k.alg
}

// IsCOSE reports whether the key is a COSE key (a V2-style key) rather than
// a legacy AES-256-CBC-HMAC key.
func (k *SymmetricKey) IsCOSE() bool {
	return k != nil && k.alg != AlgAes256CbcHmac
}

// KeyID returns the key's COSE key ID. Legacy AES keys have no stored ID;
// theirs is derived as the RFC 9679 thumbprint of the key, truncated, as
// the Bitwarden SDK derives it.
func (k *SymmetricKey) KeyID() [KeyIDSize]byte {
	if k == nil {
		return [KeyIDSize]byte{}
	}
	if k.alg == AlgAes256CbcHmac {
		return symmetricKeyThumbprint(k.composite())
	}
	return k.keyID
}

// KeyIDHex is the key ID as it travels on the wire: lowercase hex of the
// 16 raw bytes.
func (k *SymmetricKey) KeyIDHex() string {
	id := k.KeyID()
	return hex.EncodeToString(id[:])
}

func (k *SymmetricKey) keyOps() []int {
	if k.ops == nil {
		return defaultKeyOps
	}
	return k.ops
}

func (k *SymmetricKey) allows(op int) bool {
	return slices.Contains(k.keyOps(), op)
}

// composite returns the 64-byte enc||mac form of a legacy key. The caller
// zeroes the result.
func (k *SymmetricKey) composite() []byte {
	out := make([]byte, 64)
	copy(out[:32], k.Enc[:])
	copy(out[32:], k.Mac[:])
	return out
}

// Clone returns an independent copy of the key.
func (k *SymmetricKey) Clone() *SymmetricKey {
	if k == nil {
		return nil
	}
	out := *k
	out.ops = slices.Clone(k.ops)
	return &out
}

// Equal reports whether two keys are the same key: same algorithm, same
// material, and for COSE keys the same key ID. The comparison of key
// material is constant time.
func (k *SymmetricKey) Equal(other *SymmetricKey) bool {
	if k == nil || other == nil || k.alg != other.alg {
		return false
	}
	if subtle.ConstantTimeCompare(k.Enc[:], other.Enc[:]) != 1 {
		return false
	}
	if k.alg == AlgAes256CbcHmac {
		return subtle.ConstantTimeCompare(k.Mac[:], other.Mac[:]) == 1
	}
	return subtle.ConstantTimeCompare(k.keyID[:], other.keyID[:]) == 1
}

// Bytes returns the key's byte encoding, as stored and transmitted in the
// legacy byte-array format: 64 raw bytes for a legacy key, and for a COSE
// key its COSE_Key serialization padded to more than 64 bytes so the two
// are distinguishable by length alone. The caller zeroes the result.
func (k *SymmetricKey) Bytes() []byte {
	if k == nil {
		return nil
	}
	if k.alg == AlgAes256CbcHmac {
		return k.composite()
	}
	return padKeyBytes(k.coseKeyBytes(), 65)
}

// encodedRaw is Bytes without the length padding: the form a COSE wrapping
// key encrypts, with the content format saying which form it is.
func (k *SymmetricKey) encodedRaw() []byte {
	if k.alg == AlgAes256CbcHmac {
		return k.composite()
	}
	return k.coseKeyBytes()
}

// SymmetricKeyFromBytes parses the byte encoding Bytes produces: exactly
// 64 bytes is a legacy AES-256-CBC-HMAC key; more is a padded COSE_Key.
// The retired 32-byte AES-CBC key is rejected.
func SymmetricKeyFromBytes(raw []byte) (*SymmetricKey, error) {
	switch {
	case len(raw) == 64:
		k := &SymmetricKey{}
		copy(k.Enc[:], raw[:32])
		copy(k.Mac[:], raw[32:])
		return k, nil
	case len(raw) > 64:
		unpadded, err := unpadKeyBytes(raw)
		if err != nil {
			return nil, err
		}
		return SymmetricKeyFromCOSEKey(unpadded)
	default:
		return nil, ErrInvalidKeyLength
	}
}

// GenerateSymmetricKey makes a new legacy AES-256-CBC-HMAC key, as used
// for per-item, attachment, and device keys.
func GenerateSymmetricKey() (*SymmetricKey, error) {
	var raw [64]byte
	defer ZeroBytes(raw[:])
	if _, err := rand.Read(raw[:]); err != nil {
		return nil, err
	}
	return SymmetricKeyFromBytes(raw[:])
}

// GenerateXAes256GcmKey makes a new XAES-256-GCM COSE key with a random
// key ID, the V2 user key form.
func GenerateXAes256GcmKey() (*SymmetricKey, error) {
	k := &SymmetricKey{alg: AlgXAes256Gcm}
	if _, err := rand.Read(k.Enc[:]); err != nil {
		return nil, err
	}
	if _, err := rand.Read(k.keyID[:]); err != nil {
		k.Zero()
		return nil, err
	}
	return k, nil
}

// NewXAes256GcmKey builds an XAES-256-GCM COSE key from existing key
// material and key ID, for fixtures and key import.
func NewXAes256GcmKey(material, keyID []byte) (*SymmetricKey, error) {
	if len(material) != 32 || len(keyID) != KeyIDSize {
		return nil, ErrInvalidKeyLength
	}
	k := &SymmetricKey{alg: AlgXAes256Gcm}
	copy(k.Enc[:], material)
	copy(k.keyID[:], keyID)
	return k, nil
}

// padKeyBytes pads b with PKCS#7-style padding (the last n bytes all hold
// n, at least one) to at least minLength bytes.
func padKeyBytes(b []byte, minLength int) []byte {
	pad := minLength - len(b)
	if pad < 1 {
		pad = 1
	}
	out := make([]byte, len(b)+pad)
	copy(out, b)
	for i := len(b); i < len(out); i++ {
		out[i] = byte(pad)
	}
	return out
}

// unpadKeyBytes removes padKeyBytes padding. Every padding byte is
// checked, not just the length byte.
func unpadKeyBytes(b []byte) ([]byte, error) {
	if len(b) == 0 {
		return nil, ErrInvalidPadding
	}
	pad := int(b[len(b)-1])
	if pad == 0 || pad > len(b) {
		return nil, ErrInvalidPadding
	}
	for _, c := range b[len(b)-pad:] {
		if int(c) != pad {
			return nil, ErrInvalidPadding
		}
	}
	return b[:len(b)-pad], nil
}

// symmetricKeyThumbprint is the RFC 9679 COSE key thumbprint of a
// symmetric key with the given k bytes, truncated to a key ID. Only the
// required parameters (kty and k) are hashed, as a deterministic CBOR map.
func symmetricKeyThumbprint(keyBytes []byte) [KeyIDSize]byte {
	params := []cborPair{
		{cborIntValue(1), cborIntValue(4)}, // kty: Symmetric
		{cborIntValue(-1), cborBytesValue(keyBytes)},
	}
	sort.Slice(params, func(i, j int) bool {
		return string(encodeCBOR(params[i].key)) < string(encodeCBOR(params[j].key))
	})
	sum := sha256.Sum256(encodeCBOR(cborValue{kind: cborMap, pairs: params}))
	var id [KeyIDSize]byte
	copy(id[:], sum[:KeyIDSize])
	return id
}

func ZeroBytes(b []byte) {
	clear(b)
}
