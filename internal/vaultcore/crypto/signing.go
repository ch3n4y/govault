package crypto

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/subtle"
)

// V2 accounts carry an ML-DSA-44 signing key pair. The signing key is
// wrapped by the user key; the verifying key authenticates the signed
// public key and the signed security state, both COSE_Sign1 objects whose
// protected header names a namespace so one cannot be replayed as the
// other.

const (
	akpLabelPub  = -1
	akpLabelPriv = -2
)

// SigningNamespace domain-separates signed objects.
type SigningNamespace int64

const (
	NamespaceSignedPublicKey SigningNamespace = 1
	NamespaceSecurityState   SigningNamespace = 2
)

// VerifyingKey is an ML-DSA-44 verifying key with its COSE key ID.
type VerifyingKey struct {
	keyID [KeyIDSize]byte
	pub   []byte
}

func (v *VerifyingKey) KeyID() [KeyIDSize]byte { return v.keyID }

// COSEBytes serializes the verifying key as an AKP COSE_Key.
func (v *VerifyingKey) COSEBytes() []byte {
	return encodeCBOR(cborValue{kind: cborMap, pairs: []cborPair{
		{cborIntValue(1), cborIntValue(coseKeyTypeAKP)},
		{cborIntValue(2), cborBytesValue(v.keyID[:])},
		{cborIntValue(3), cborIntValue(coseAlgMLDSA44)},
		{cborIntValue(4), cborValue{kind: cborArray, arr: []cborValue{cborIntValue(keyOpVerify)}}},
		{cborIntValue(akpLabelPub), cborBytesValue(v.pub)},
	}})
}

// ParseVerifyingKey parses an AKP COSE_Key ML-DSA-44 verifying key.
func ParseVerifyingKey(raw []byte) (*VerifyingKey, error) {
	kid, pub, _, err := parseAKPKey(raw, false)
	if err != nil {
		return nil, err
	}
	return &VerifyingKey{keyID: kid, pub: pub}, nil
}

// SigningKey is an ML-DSA-44 signing key: a 32-byte seed and the verifying
// key derived from it, with their COSE key ID.
type SigningKey struct {
	keyID [KeyIDSize]byte
	seed  [32]byte
	pub   []byte
}

func (s *SigningKey) Zero() {
	if s == nil {
		return
	}
	clear(s.seed[:])
	clear(s.keyID[:])
}

func (s *SigningKey) KeyID() [KeyIDSize]byte { return s.keyID }

// VerifyingKey returns the public half of the signing key.
func (s *SigningKey) VerifyingKey() *VerifyingKey {
	return &VerifyingKey{keyID: s.keyID, pub: append([]byte(nil), s.pub...)}
}

// COSEBytes serializes the signing key as an AKP COSE_Key, seed included:
// handle the result as key material.
func (s *SigningKey) COSEBytes() []byte {
	return encodeCBOR(cborValue{kind: cborMap, pairs: []cborPair{
		{cborIntValue(1), cborIntValue(coseKeyTypeAKP)},
		{cborIntValue(2), cborBytesValue(s.keyID[:])},
		{cborIntValue(3), cborIntValue(coseAlgMLDSA44)},
		{cborIntValue(4), cborValue{kind: cborArray, arr: []cborValue{cborIntValue(keyOpSign)}}},
		{cborIntValue(akpLabelPub), cborBytesValue(s.pub)},
		{cborIntValue(akpLabelPriv), cborBytesValue(s.seed[:])},
	}})
}

// GenerateSigningKey makes a new ML-DSA-44 signing key with a random key ID.
func GenerateSigningKey() (*SigningKey, error) {
	s := &SigningKey{}
	if _, err := rand.Read(s.seed[:]); err != nil {
		return nil, err
	}
	if _, err := rand.Read(s.keyID[:]); err != nil {
		s.Zero()
		return nil, err
	}
	pub, err := mldsaPublicFromSeed(s.seed[:])
	if err != nil {
		s.Zero()
		return nil, err
	}
	s.pub = pub
	return s, nil
}

// SigningKeyFromSeed builds an ML-DSA-44 signing key from a 32-byte seed
// and key ID, for fixtures and key import.
func SigningKeyFromSeed(seed, keyID []byte) (*SigningKey, error) {
	if len(seed) != 32 || len(keyID) != KeyIDSize {
		return nil, ErrInvalidKeyLength
	}
	s := &SigningKey{}
	copy(s.seed[:], seed)
	copy(s.keyID[:], keyID)
	pub, err := mldsaPublicFromSeed(s.seed[:])
	if err != nil {
		s.Zero()
		return nil, err
	}
	s.pub = pub
	return s, nil
}

// ParseSigningKey parses an AKP COSE_Key ML-DSA-44 signing key. The stored
// public key must match the one derived from the seed.
func ParseSigningKey(raw []byte) (*SigningKey, error) {
	kid, pub, seed, err := parseAKPKey(raw, true)
	if err != nil {
		return nil, err
	}
	derived, err := mldsaPublicFromSeed(seed)
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare(derived, pub) != 1 {
		return nil, ErrInvalidSignature
	}
	s := &SigningKey{keyID: kid, pub: pub}
	copy(s.seed[:], seed)
	return s, nil
}

func parseAKPKey(raw []byte, wantSeed bool) (kid [KeyIDSize]byte, pub, seed []byte, err error) {
	v, derr := decodeCBOR(raw)
	if derr != nil || v.kind != cborMap {
		return kid, nil, nil, ErrInvalidCOSEMessage
	}
	kty, ok := v.lookup(1)
	if !ok || kty.kind != cborInt || kty.i != coseKeyTypeAKP {
		return kid, nil, nil, ErrInvalidCOSEMessage
	}
	alg, ok := v.lookup(3)
	if !ok || alg.kind != cborInt || alg.i != coseAlgMLDSA44 {
		return kid, nil, nil, ErrInvalidCOSEMessage
	}
	kidVal, ok := v.lookup(2)
	if !ok || kidVal.kind != cborBytes || len(kidVal.b) != KeyIDSize {
		return kid, nil, nil, ErrInvalidCOSEMessage
	}
	copy(kid[:], kidVal.b)
	pubVal, ok := v.lookup(akpLabelPub)
	if !ok || pubVal.kind != cborBytes || len(pubVal.b) != mldsa.MLDSA44PublicKeySize {
		return kid, nil, nil, ErrInvalidCOSEMessage
	}
	pub = pubVal.b
	if wantSeed {
		seedVal, ok := v.lookup(akpLabelPriv)
		if !ok || seedVal.kind != cborBytes || len(seedVal.b) != 32 {
			return kid, nil, nil, ErrInvalidCOSEMessage
		}
		seed = seedVal.b
	}
	return kid, pub, seed, nil
}

func mldsaPublicFromSeed(seed []byte) ([]byte, error) {
	priv, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), seed)
	if err != nil {
		return nil, err
	}
	return priv.PublicKey().Bytes(), nil
}

// SignObject signs payload (CBOR) as a COSE_Sign1 object in namespace ns.
func (s *SigningKey) SignObject(payload []byte, ns SigningNamespace) ([]byte, error) {
	protected := encodeCBOR(cborValue{kind: cborMap, pairs: []cborPair{
		{cborIntValue(coseLabelAlg), cborIntValue(coseAlgMLDSA44)},
		{cborIntValue(coseLabelContentType), cborIntValue(60)}, // application/cbor
		{cborIntValue(coseLabelKeyID), cborBytesValue(s.keyID[:])},
		{cborIntValue(coseLabelSigningNamespace), cborIntValue(int64(ns))},
	}})
	priv, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), s.seed[:])
	if err != nil {
		return nil, err
	}
	sig, err := priv.Sign(nil, sigStructure(protected, payload), &mldsa.Options{})
	if err != nil {
		return nil, err
	}
	return encodeCBOR(cborValue{kind: cborArray, arr: []cborValue{
		cborBytesValue(protected),
		{kind: cborMap},
		cborBytesValue(payload),
		cborBytesValue(sig),
	}}), nil
}

// VerifySignedObject verifies a COSE_Sign1 object against the verifying
// key and namespace and returns its payload. The protected header must
// name ML-DSA-44, CBOR content, this key's ID, and the expected namespace.
func (v *VerifyingKey) VerifySignedObject(raw []byte, ns SigningNamespace) ([]byte, error) {
	msg, err := decodeCBOR(raw)
	if err != nil || msg.kind != cborArray || len(msg.arr) != 4 {
		return nil, ErrInvalidCOSEMessage
	}
	protected, unprotected, payload, sig := msg.arr[0], msg.arr[1], msg.arr[2], msg.arr[3]
	if protected.kind != cborBytes || unprotected.kind != cborMap ||
		payload.kind != cborBytes || sig.kind != cborBytes {
		return nil, ErrInvalidCOSEMessage
	}
	header, err := decodeCBOR(protected.b)
	if err != nil || header.kind != cborMap {
		return nil, ErrInvalidCOSEMessage
	}
	alg, ok := header.lookup(coseLabelAlg)
	if !ok || alg.kind != cborInt || alg.i != coseAlgMLDSA44 {
		return nil, ErrInvalidSignature
	}
	ct, ok := header.lookup(coseLabelContentType)
	if !ok || ct.kind != cborInt || ct.i != 60 {
		return nil, ErrInvalidSignature
	}
	kid, ok := header.lookup(coseLabelKeyID)
	if !ok || kid.kind != cborBytes ||
		subtle.ConstantTimeCompare(kid.b, v.keyID[:]) != 1 {
		return nil, ErrWrongKeyID
	}
	nsVal, ok := header.lookup(coseLabelSigningNamespace)
	if !ok || nsVal.kind != cborInt || nsVal.i != int64(ns) {
		return nil, ErrInvalidSignature
	}
	pub, err := mldsa.NewPublicKey(mldsa.MLDSA44(), v.pub)
	if err != nil {
		return nil, err
	}
	if err := mldsa.Verify(pub, sigStructure(protected.b, payload.b), sig.b, &mldsa.Options{}); err != nil {
		return nil, ErrInvalidSignature
	}
	return payload.b, nil
}

// sigStructure is the COSE Sig_structure for Sign1 with empty external data.
func sigStructure(protected, payload []byte) []byte {
	return encodeCBOR(cborValue{kind: cborArray, arr: []cborValue{
		cborTextValue("Signature1"),
		cborBytesValue(protected),
		cborBytesValue(nil),
		cborBytesValue(payload),
	}})
}

// SignedPublicKey is the verified content of a signed public key object.
type SignedPublicKey struct {
	// Algorithm is 0 for RSA-OAEP-SHA1, 1 for the ML-KEM composite.
	Algorithm int64
	// ContentFormat is 0 for SPKI DER, 1 for a COSE_Key.
	ContentFormat int64
	PublicKey     []byte
}

// VerifySignedPublicKey verifies a signed public key object and returns
// its content.
func (v *VerifyingKey) VerifySignedPublicKey(raw []byte) (*SignedPublicKey, error) {
	payload, err := v.VerifySignedObject(raw, NamespaceSignedPublicKey)
	if err != nil {
		return nil, err
	}
	msg, err := decodeCBOR(payload)
	if err != nil || msg.kind != cborMap {
		return nil, ErrInvalidCOSEMessage
	}
	alg, ok1 := msg.lookupText("algorithm")
	format, ok2 := msg.lookupText("contentFormat")
	pub, ok3 := msg.lookupText("publicKey")
	if !ok1 || !ok2 || !ok3 || alg.kind != cborInt || format.kind != cborInt || pub.kind != cborBytes {
		return nil, ErrInvalidCOSEMessage
	}
	return &SignedPublicKey{Algorithm: alg.i, ContentFormat: format.i, PublicKey: pub.b}, nil
}

// VerifySecurityState verifies a signed security state object and returns
// its version.
func (v *VerifyingKey) VerifySecurityState(raw []byte) (uint64, error) {
	payload, err := v.VerifySignedObject(raw, NamespaceSecurityState)
	if err != nil {
		return 0, err
	}
	msg, err := decodeCBOR(payload)
	if err != nil || msg.kind != cborMap {
		return 0, ErrInvalidCOSEMessage
	}
	version, ok := msg.lookupText("version")
	if !ok || version.kind != cborInt || version.i < 0 {
		return 0, ErrInvalidCOSEMessage
	}
	return uint64(version.i), nil
}

// SignSecurityState signs a security state payload for version. It exists
// for the fake server fixture; GoVault never creates account state.
func (s *SigningKey) SignSecurityState(version uint64) ([]byte, error) {
	payload := encodeCBOR(cborValue{kind: cborMap, pairs: []cborPair{
		{cborTextValue("version"), cborIntValue(int64(version))},
	}})
	return s.SignObject(payload, NamespaceSecurityState)
}

// SignPublicKey signs a signed-public-key payload. It exists for the fake
// server fixture; GoVault never creates account state.
func (s *SigningKey) SignPublicKey(algorithm, contentFormat int64, publicKey []byte) ([]byte, error) {
	payload := encodeCBOR(cborValue{kind: cborMap, pairs: []cborPair{
		{cborTextValue("algorithm"), cborIntValue(algorithm)},
		{cborTextValue("contentFormat"), cborIntValue(contentFormat)},
		{cborTextValue("publicKey"), cborBytesValue(publicKey)},
	}})
	return s.SignObject(payload, NamespaceSignedPublicKey)
}
