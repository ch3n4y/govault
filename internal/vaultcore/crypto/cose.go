package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"fmt"
	"slices"

	"golang.org/x/crypto/chacha20poly1305"
)

// COSE algorithm identifiers. XChaCha20-Poly1305, XAES-256-GCM, and the
// AES-256-CBC-HMAC AEAD are Bitwarden private-use values; A256GCM and
// ML-DSA-44 are IANA assigned.
const (
	coseAlgA256GCM            = 3
	coseAlgMLDSA44            = -48
	coseAlgXChaCha20Poly1305  = -70000
	coseAlgXAes256Gcm         = -70010
	coseAlgAes256CbcHmacAead  = -70011
	coseKeyTypeSymmetric      = 4
	coseKeyTypeAKP            = 7
	coseLabelAlg              = 1
	coseLabelContentType      = 3
	coseLabelKeyID            = 4
	coseLabelIV               = 5
	coseLabelSigningNamespace = -80000
)

// ContentFormat describes what the plaintext of a COSE message is, carried
// in the protected header's content type. The values are Bitwarden's:
// three private-use media types and the IANA CoAP content-format numbers
// for the rest.
type ContentFormat int

const (
	// FormatUnspecified is the content of a legacy (type 2) EncString,
	// which carries no content format.
	FormatUnspecified ContentFormat = iota
	// FormatUTF8 is padded UTF-8 text: vault item and folder fields.
	FormatUTF8
	// FormatPkcs8PrivateKey is a PKCS#8 DER private key.
	FormatPkcs8PrivateKey
	// FormatSPKIPublicKey is an SPKI DER public key.
	FormatSPKIPublicKey
	// FormatCOSEKey is a serialized COSE_Key.
	FormatCOSEKey
	// FormatLegacyKey is a symmetric key in the legacy byte encoding
	// (64 bytes, or a padded COSE_Key of more than 64 bytes).
	FormatLegacyKey
	// FormatOctetStream is raw bytes: attachment contents.
	FormatOctetStream
	// FormatCBOR is CBOR-serialized data.
	FormatCBOR
	// FormatCOSESign1 is a COSE_Sign1 message.
	FormatCOSESign1
	// FormatCOSEEncrypt0 is a COSE_Encrypt0 message.
	FormatCOSEEncrypt0
)

// headerValue returns the protected-header content type for the format:
// a text string or a CoAP content-format number.
func (f ContentFormat) headerValue() (cborValue, bool) {
	switch f {
	case FormatUTF8:
		return cborTextValue("application/x.bitwarden.utf8-padded"), true
	case FormatLegacyKey:
		return cborTextValue("application/x.bitwarden.legacy-key"), true
	case FormatSPKIPublicKey:
		return cborTextValue("application/x.bitwarden.spki-public-key"), true
	case FormatPkcs8PrivateKey:
		return cborIntValue(284), true
	case FormatCOSEKey:
		return cborIntValue(101), true
	case FormatOctetStream:
		return cborIntValue(42), true
	case FormatCBOR:
		return cborIntValue(60), true
	case FormatCOSESign1:
		return cborIntValue(18), true
	case FormatCOSEEncrypt0:
		return cborIntValue(16), true
	default:
		return cborValue{}, false
	}
}

func contentFormatFromHeader(v cborValue) (ContentFormat, bool) {
	for _, f := range []ContentFormat{
		FormatUTF8, FormatLegacyKey, FormatSPKIPublicKey, FormatPkcs8PrivateKey,
		FormatCOSEKey, FormatOctetStream, FormatCBOR,
	} {
		hv, _ := f.headerValue()
		if hv.kind == v.kind && hv.i == v.i && hv.s == v.s {
			return f, true
		}
	}
	return FormatUnspecified, false
}

// coseAlg returns the COSE algorithm identifier for a key algorithm.
func coseAlg(alg SymmetricKeyAlgorithm) int64 {
	switch alg {
	case AlgXChaCha20Poly1305:
		return coseAlgXChaCha20Poly1305
	case AlgXAes256Gcm:
		return coseAlgXAes256Gcm
	case AlgAes256Gcm:
		return coseAlgA256GCM
	default:
		return coseAlgAes256CbcHmacAead
	}
}

// nonceSize is the COSE IV length for a key algorithm.
func nonceSize(alg SymmetricKeyAlgorithm) int {
	switch alg {
	case AlgXChaCha20Poly1305, AlgXAes256Gcm:
		return 24
	case AlgAes256Gcm:
		return 12
	default:
		return aes.BlockSize
	}
}

// coseKeyBytes serializes the key as a COSE_Key. A legacy key serializes
// with the AES-256-CBC-HMAC AEAD algorithm, its derived key ID, and the
// fixed operation set, as the Bitwarden SDK writes it.
func (k *SymmetricKey) coseKeyBytes() []byte {
	material := k.Enc[:]
	if k.alg == AlgAes256CbcHmac {
		defer func() { ZeroBytes(material) }()
		material = k.composite()
	}
	ops := make([]cborValue, len(k.keyOps()))
	for i, op := range k.keyOps() {
		ops[i] = cborIntValue(int64(op))
	}
	keyID := k.KeyID()
	return encodeCBOR(cborValue{kind: cborMap, pairs: []cborPair{
		{cborIntValue(1), cborIntValue(coseKeyTypeSymmetric)},
		{cborIntValue(2), cborBytesValue(keyID[:])},
		{cborIntValue(3), cborIntValue(coseAlg(k.alg))},
		{cborIntValue(4), cborValue{kind: cborArray, arr: ops}},
		{cborIntValue(-1), cborBytesValue(material)},
	}})
}

// SymmetricKeyFromCOSEKey parses a COSE_Key symmetric key.
func SymmetricKeyFromCOSEKey(raw []byte) (*SymmetricKey, error) {
	v, err := decodeCBOR(raw)
	if err != nil || v.kind != cborMap {
		return nil, ErrInvalidKeyLength
	}
	kty, ok := v.lookup(1)
	if !ok || kty.kind != cborInt || kty.i != coseKeyTypeSymmetric {
		return nil, ErrInvalidKeyLength
	}
	algVal, ok := v.lookup(3)
	if !ok || algVal.kind != cborInt {
		return nil, ErrInvalidKeyLength
	}
	kidVal, ok := v.lookup(2)
	if !ok || kidVal.kind != cborBytes || len(kidVal.b) != KeyIDSize {
		return nil, ErrInvalidKeyLength
	}
	material, ok := v.lookup(-1)
	if !ok || material.kind != cborBytes {
		return nil, ErrInvalidKeyLength
	}
	var ops []int
	if opsVal, ok := v.lookup(4); ok {
		if opsVal.kind != cborArray {
			return nil, ErrInvalidKeyLength
		}
		for _, op := range opsVal.arr {
			if op.kind != cborInt {
				return nil, ErrInvalidKeyLength
			}
			switch op.i {
			case keyOpEncrypt, keyOpDecrypt, keyOpWrapKey, keyOpUnwrapKey:
				ops = append(ops, int(op.i))
			default:
				return nil, ErrInvalidKeyLength
			}
		}
	}

	k := &SymmetricKey{ops: ops}
	copy(k.keyID[:], kidVal.b)
	switch algVal.i {
	case coseAlgXChaCha20Poly1305:
		k.alg = AlgXChaCha20Poly1305
	case coseAlgXAes256Gcm:
		k.alg = AlgXAes256Gcm
	case coseAlgA256GCM:
		k.alg = AlgAes256Gcm
	case coseAlgAes256CbcHmacAead:
		// A legacy key in COSE form: the key ID and operations are
		// derived and fixed, and must match what is stored.
		if len(material.b) != 64 {
			return nil, ErrInvalidKeyLength
		}
		copy(k.Enc[:], material.b[:32])
		copy(k.Mac[:], material.b[32:])
		derived := symmetricKeyThumbprint(material.b)
		if subtle.ConstantTimeCompare(derived[:], kidVal.b) != 1 ||
			!slices.Equal(ops, defaultKeyOps) {
			k.Zero()
			return nil, ErrInvalidKeyLength
		}
		k.ops = nil
		clear(k.keyID[:])
		return k, nil
	default:
		return nil, ErrInvalidKeyLength
	}
	if len(material.b) != 32 {
		return nil, ErrInvalidKeyLength
	}
	copy(k.Enc[:], material.b)
	return k, nil
}

// coseEncrypt0 is a parsed COSE_Encrypt0 message. The protected header
// bytes are kept verbatim: they are part of the AEAD associated data.
type coseEncrypt0 struct {
	protected   []byte
	header      cborValue // decoded protected header map
	iv          []byte
	hasIV       bool
	ciphertext  []byte
	unprotected cborValue
}

func parseCOSEEncrypt0(raw []byte) (*coseEncrypt0, error) {
	v, err := decodeCBOR(raw)
	if err != nil || v.kind != cborArray || len(v.arr) != 3 {
		return nil, ErrInvalidCOSEMessage
	}
	protected, unprotected, ct := v.arr[0], v.arr[1], v.arr[2]
	if protected.kind != cborBytes || unprotected.kind != cborMap || ct.kind != cborBytes {
		return nil, ErrInvalidCOSEMessage
	}
	msg := &coseEncrypt0{protected: protected.b, ciphertext: ct.b, unprotected: unprotected}
	if len(protected.b) > 0 {
		header, err := decodeCBOR(protected.b)
		if err != nil || header.kind != cborMap {
			return nil, ErrInvalidCOSEMessage
		}
		msg.header = header
	}
	if iv, ok := unprotected.lookup(coseLabelIV); ok {
		if iv.kind != cborBytes {
			return nil, ErrInvalidCOSEMessage
		}
		msg.iv, msg.hasIV = iv.b, true
	}
	return msg, nil
}

// aad is the COSE Enc_structure for Encrypt0 with empty external data.
func (m *coseEncrypt0) aad() []byte {
	return encodeCBOR(cborValue{kind: cborArray, arr: []cborValue{
		cborTextValue("Encrypt0"),
		cborBytesValue(m.protected),
		cborBytesValue(nil),
	}})
}

// encryptCOSE encrypts plaintext under key as a COSE_Encrypt0 message with
// the given content format. UTF-8 content is padded to a 32-byte block
// boundary so the ciphertext length hides the exact plaintext length.
func encryptCOSE(plaintext []byte, key *SymmetricKey, format ContentFormat) ([]byte, error) {
	contentType, ok := format.headerValue()
	if !ok {
		return nil, fmt.Errorf("%w: content format %d", ErrUnsupportedEncType, format)
	}
	if key.alg != AlgAes256CbcHmac && !key.allows(keyOpEncrypt) {
		return nil, ErrKeyOperationNotSupported
	}
	pt := plaintext
	if format == FormatUTF8 {
		pt = padKeyBytes(plaintext, 32*(1+len(plaintext)/32))
		defer ZeroBytes(pt)
	}
	nonce := make([]byte, nonceSize(key.alg))
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	keyID := key.KeyID()
	protected := encodeCBOR(cborValue{kind: cborMap, pairs: []cborPair{
		{cborIntValue(coseLabelAlg), cborIntValue(coseAlg(key.alg))},
		{cborIntValue(coseLabelContentType), contentType},
		{cborIntValue(coseLabelKeyID), cborBytesValue(keyID[:])},
	}})
	msg := &coseEncrypt0{protected: protected}
	ct, err := aeadSeal(key, nonce, pt, msg.aad())
	if err != nil {
		return nil, err
	}
	return encodeCBOR(cborValue{kind: cborArray, arr: []cborValue{
		cborBytesValue(protected),
		{kind: cborMap, pairs: []cborPair{
			{cborIntValue(coseLabelIV), cborBytesValue(nonce)},
		}},
		cborBytesValue(ct),
	}}), nil
}

// decryptCOSE authenticates and decrypts a COSE_Encrypt0 message under
// key, returning the plaintext and its content format. The protected
// algorithm must match the key, the content type must be known, and the
// key ID must be the key's.
func decryptCOSE(raw []byte, key *SymmetricKey) ([]byte, ContentFormat, error) {
	msg, err := parseCOSEEncrypt0(raw)
	if err != nil {
		return nil, FormatUnspecified, err
	}
	algVal, ok := msg.header.lookup(coseLabelAlg)
	if !ok || algVal.kind != cborInt {
		return nil, FormatUnspecified, ErrInvalidCOSEMessage
	}
	if algVal.i != coseAlg(key.alg) {
		return nil, FormatUnspecified, ErrWrongKeyType
	}
	ctVal, ok := msg.header.lookup(coseLabelContentType)
	if !ok {
		return nil, FormatUnspecified, ErrInvalidCOSEMessage
	}
	format, ok := contentFormatFromHeader(ctVal)
	if !ok {
		return nil, FormatUnspecified, ErrInvalidCOSEMessage
	}
	kidVal, ok := msg.header.lookup(coseLabelKeyID)
	keyID := key.KeyID()
	if !ok || kidVal.kind != cborBytes ||
		subtle.ConstantTimeCompare(kidVal.b, keyID[:]) != 1 {
		return nil, FormatUnspecified, ErrWrongKeyID
	}
	if !msg.hasIV || len(msg.iv) != nonceSize(key.alg) {
		return nil, FormatUnspecified, ErrInvalidCOSEMessage
	}
	if key.alg != AlgAes256CbcHmac && !key.allows(keyOpDecrypt) {
		return nil, FormatUnspecified, ErrKeyOperationNotSupported
	}
	pt, err := aeadOpen(key, msg.iv, msg.ciphertext, msg.aad())
	if err != nil {
		return nil, FormatUnspecified, err
	}
	if format == FormatUTF8 {
		unpadded, err := unpadKeyBytes(pt)
		if err != nil {
			ZeroBytes(pt)
			return nil, FormatUnspecified, err
		}
		out := append([]byte(nil), unpadded...)
		ZeroBytes(pt)
		return out, format, nil
	}
	return pt, format, nil
}

// aeadSeal encrypts with the key's AEAD. A legacy key seals with the
// AES-256-CBC-HMAC AEAD construction; that path is decrypt-only in the
// Bitwarden SDK until 2027, so callers must not select it for new data
// (EncryptBytes keeps legacy keys on type 2). It exists so the
// construction is complete and testable.
func aeadSeal(key *SymmetricKey, nonce, plaintext, aad []byte) ([]byte, error) {
	switch key.alg {
	case AlgXChaCha20Poly1305:
		aead, err := chacha20poly1305.NewX(key.Enc[:])
		if err != nil {
			return nil, err
		}
		return aead.Seal(nil, nonce, plaintext, aad), nil
	case AlgXAes256Gcm:
		return xaesSeal(key.Enc[:], nonce, plaintext, aad)
	case AlgAes256Gcm:
		aead, err := aesGCM(key.Enc[:])
		if err != nil {
			return nil, err
		}
		return aead.Seal(nil, nonce, plaintext, aad), nil
	default:
		return cbcHmacAeadSeal(key, nonce, plaintext, aad)
	}
}

func aeadOpen(key *SymmetricKey, nonce, ciphertext, aad []byte) ([]byte, error) {
	switch key.alg {
	case AlgXChaCha20Poly1305:
		aead, err := chacha20poly1305.NewX(key.Enc[:])
		if err != nil {
			return nil, err
		}
		pt, err := aead.Open(nil, nonce, ciphertext, aad)
		if err != nil {
			return nil, ErrInvalidMAC
		}
		return pt, nil
	case AlgXAes256Gcm:
		pt, err := xaesOpen(key.Enc[:], nonce, ciphertext, aad)
		if err != nil {
			return nil, ErrInvalidMAC
		}
		return pt, nil
	case AlgAes256Gcm:
		aead, err := aesGCM(key.Enc[:])
		if err != nil {
			return nil, err
		}
		pt, err := aead.Open(nil, nonce, ciphertext, aad)
		if err != nil {
			return nil, ErrInvalidMAC
		}
		return pt, nil
	default:
		return cbcHmacAeadOpen(key, nonce, ciphertext, aad)
	}
}

func aesGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// The AES-256-CBC-HMAC-SHA256 AEAD: AES-256-CBC with PKCS#7 padding,
// encrypt-then-MAC. The MAC covers a domain string, the IV, and the
// length-prefixed ciphertext and associated data, and is appended to the
// ciphertext. Decryption verifies the MAC in constant time before
// decrypting.
const cbcHmacAeadDomain = "bitwarden.aes256-cbc-hmac-sha256-aead.v1"

func cbcHmacAeadMAC(key *SymmetricKey, iv, ct, aad []byte) []byte {
	h := hmac.New(sha256.New, key.Mac[:])
	h.Write([]byte(cbcHmacAeadDomain))
	h.Write(iv)
	var lenBuf [8]byte
	binary.BigEndian.PutUint64(lenBuf[:], uint64(len(ct)))
	h.Write(lenBuf[:])
	h.Write(ct)
	binary.BigEndian.PutUint64(lenBuf[:], uint64(len(aad)))
	h.Write(lenBuf[:])
	h.Write(aad)
	return h.Sum(nil)
}

func cbcHmacAeadSeal(key *SymmetricKey, iv, plaintext, aad []byte) ([]byte, error) {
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
	return append(ct, cbcHmacAeadMAC(key, iv, ct, aad)...), nil
}

func cbcHmacAeadOpen(key *SymmetricKey, iv, ciphertext, aad []byte) ([]byte, error) {
	if len(iv) != aes.BlockSize {
		return nil, ErrInvalidIV
	}
	if len(ciphertext) <= sha256.Size {
		return nil, ErrInvalidEncString
	}
	ct, mac := ciphertext[:len(ciphertext)-sha256.Size], ciphertext[len(ciphertext)-sha256.Size:]
	if len(ct)%aes.BlockSize != 0 {
		return nil, ErrInvalidEncString
	}
	if !hmac.Equal(mac, cbcHmacAeadMAC(key, iv, ct, aad)) {
		return nil, ErrInvalidMAC
	}
	return decryptAESCBC(key.Enc[:], iv, ct)
}
