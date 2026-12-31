package state

import (
	"bytes"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"errors"

	"github.com/ch3n4y/govault/internal/vaultcore/api"
	"github.com/ch3n4y/govault/internal/vaultcore/crypto"
)

// ErrAccountKeysInconsistent means the account's cryptographic state does
// not hang together: a V2 user key without the V2 key material, V2 fields
// on a V1 account, or a private key that does not match the signed public
// key. The vault is not opened on inconsistent state.
var ErrAccountKeysInconsistent = errors.New("state: account cryptographic state is inconsistent")

// ErrAccountKeysTampered means a signed object of a V2 account (the signed
// public key or the security state) failed verification, or disagrees with
// the unsigned copies the server sent.
var ErrAccountKeysTampered = errors.New("state: account cryptographic state failed verification")

// accountState is the verified cryptographic state of the account: which
// encryption version it uses, the signed security state version (0 when
// the server sent no accountKeys to verify), and the account private key
// when it is an RSA key GoVault can unwrap organization keys with.
type accountState struct {
	v2              bool
	securityVersion uint64
	privateKey      *rsa.PrivateKey
}

func (a *accountState) zero() {
	if a != nil && a.privateKey != nil {
		crypto.ZeroPrivateKey(a.privateKey)
		a.privateKey = nil
	}
}

// verifyAccountState checks the profile's key material against the user
// key, as the Bitwarden SDK's account cryptographic state initialization
// does. A V1 account has only a private key wrapped by a legacy user key;
// some V1 private keys are unreadable, and those accounts still open with
// no private key. A V2 account's private key, signing key, signed public
// key, and signed security state must all be present and verify; anything
// else refuses the vault rather than opening it on downgraded state.
//
// A server that sends no accountKeys at all for a V2 account (older
// Vaultwarden) leaves nothing to verify: the vault opens with security
// version 0, and the caller records that the state went unverified.
func verifyAccountState(p *api.Profile, userKey *crypto.SymmetricKey) (*accountState, error) {
	wrapped := wrappedPrivateKey(p)
	wrappedType, wrappedOK := encStringType(wrapped)
	v2 := userKey.IsCOSE() || (wrappedOK && wrappedType == crypto.EncCOSEEncrypt0B64)

	if !v2 {
		if ak := p.AccountKeys; ak != nil && (ak.SignatureKeyPair != nil || ak.SecurityState != nil) {
			return nil, ErrAccountKeysInconsistent
		}
		st := &accountState{}
		if wrapped != "" {
			if priv, err := crypto.DecryptPrivateKey(wrapped, userKey); err == nil {
				st.privateKey = priv
			}
		}
		return st, nil
	}

	// V2: the user key is a COSE key and the private key is wrapped in a
	// type 7 EncString. XChaCha20-Poly1305 user keys from early V2
	// accounts are accepted alongside XAES-256-GCM.
	if !userKey.IsCOSE() || userKey.Algorithm() == crypto.AlgAes256Gcm {
		return nil, ErrAccountKeysInconsistent
	}
	if wrapped != "" && (!wrappedOK || wrappedType != crypto.EncCOSEEncrypt0B64) {
		return nil, ErrAccountKeysInconsistent
	}
	st := &accountState{v2: true}
	ak := p.AccountKeys
	if ak == nil {
		priv, err := decryptAccountPrivateKey(wrapped, userKey)
		if err != nil {
			return nil, err
		}
		st.privateKey = priv
		return st, nil
	}
	if ak.SignatureKeyPair == nil || ak.SignatureKeyPair.WrappedSigningKey == "" ||
		ak.PublicKeyEncryptionKeyPair == nil || ak.PublicKeyEncryptionKeyPair.SignedPublicKey == "" ||
		ak.SecurityState == nil || ak.SecurityState.SecurityState == "" ||
		wrapped == "" {
		return nil, ErrAccountKeysInconsistent
	}

	signingKey, err := unwrapSigningKey(ak.SignatureKeyPair.WrappedSigningKey, userKey)
	if err != nil {
		return nil, err
	}
	defer signingKey.Zero()
	verifyingKey := signingKey.VerifyingKey()
	if vk := ak.SignatureKeyPair.VerifyingKey; vk != "" {
		raw, err := base64.StdEncoding.DecodeString(vk)
		if err != nil {
			return nil, ErrAccountKeysTampered
		}
		parsed, err := crypto.ParseVerifyingKey(raw)
		if err != nil || parsed.KeyID() != verifyingKey.KeyID() ||
			!bytes.Equal(parsed.COSEBytes(), verifyingKey.COSEBytes()) {
			return nil, ErrAccountKeysTampered
		}
	}

	signedRaw, err := base64.StdEncoding.DecodeString(ak.PublicKeyEncryptionKeyPair.SignedPublicKey)
	if err != nil {
		return nil, ErrAccountKeysTampered
	}
	signedPub, err := verifyingKey.VerifySignedPublicKey(signedRaw)
	if err != nil {
		return nil, ErrAccountKeysTampered
	}
	// Only RSA+SPKI and ML-KEM-composite+COSE_Key pairings are valid.
	rsaKey := signedPub.Algorithm == 0 && signedPub.ContentFormat == 0
	mlkemKey := signedPub.Algorithm == 1 && signedPub.ContentFormat == 1
	if !rsaKey && !mlkemKey {
		return nil, ErrAccountKeysTampered
	}
	if pub := ak.PublicKeyEncryptionKeyPair.PublicKey; rsaKey && pub != "" {
		raw, err := base64.StdEncoding.DecodeString(pub)
		if err != nil || !bytes.Equal(raw, signedPub.PublicKey) {
			return nil, ErrAccountKeysTampered
		}
	}

	stateRaw, err := base64.StdEncoding.DecodeString(ak.SecurityState.SecurityState)
	if err != nil {
		return nil, ErrAccountKeysTampered
	}
	version, err := verifyingKey.VerifySecurityState(stateRaw)
	if err != nil {
		return nil, ErrAccountKeysTampered
	}
	if v := ak.SecurityState.SecurityVersion; v > 0 && uint64(v) != version {
		return nil, ErrAccountKeysTampered
	}
	st.securityVersion = version

	priv, err := decryptAccountPrivateKey(wrapped, userKey)
	if err != nil {
		return nil, err
	}
	st.privateKey = priv
	if rsaKey {
		if priv == nil {
			return nil, ErrAccountKeysInconsistent
		}
		der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
		if err != nil || !bytes.Equal(der, signedPub.PublicKey) {
			st.zero()
			return nil, ErrAccountKeysTampered
		}
	}
	return st, nil
}

// decryptAccountPrivateKey unwraps the account private key. A composite
// ML-KEM private key decrypts but cannot unwrap organization keys, so it
// yields no key and no error.
func decryptAccountPrivateKey(wrapped string, userKey *crypto.SymmetricKey) (*rsa.PrivateKey, error) {
	if wrapped == "" {
		return nil, nil
	}
	priv, err := crypto.DecryptPrivateKey(wrapped, userKey)
	if errors.Is(err, crypto.ErrUnsupportedPrivateKey) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return priv, nil
}

func unwrapSigningKey(wrapped string, userKey *crypto.SymmetricKey) (*crypto.SigningKey, error) {
	enc, err := crypto.ParseEncString(wrapped)
	if err != nil {
		return nil, ErrAccountKeysInconsistent
	}
	raw, format, err := crypto.DecryptBytesWithFormat(enc, userKey)
	if err != nil {
		return nil, err
	}
	defer crypto.ZeroBytes(raw)
	if format != crypto.FormatCOSEKey {
		return nil, ErrAccountKeysInconsistent
	}
	key, err := crypto.ParseSigningKey(raw)
	if err != nil {
		return nil, ErrAccountKeysTampered
	}
	return key, nil
}

// encryptedByKeyID names the wrapping key of a cipher write for V2
// accounts, whose servers reject writes under a rotated-out key. V1
// writes keep omitting it, as they always have.
func encryptedByKeyID(key *crypto.SymmetricKey) *string {
	if key == nil || !key.IsCOSE() {
		return nil
	}
	id := key.KeyIDHex()
	return &id
}

func encStringType(s string) (crypto.EncType, bool) {
	if s == "" {
		return 0, false
	}
	enc, err := crypto.ParseEncString(s)
	if err != nil {
		return 0, false
	}
	return enc.Type, true
}
