package state

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"testing"

	"github.com/ch3n4y/govault/internal/vaultcore/api"
	"github.com/ch3n4y/govault/internal/vaultcore/crypto"
)

type v2Fixture struct {
	userKey    *crypto.SymmetricKey
	signingKey *crypto.SigningKey
	priv       *rsa.PrivateKey
	profile    *api.Profile
}

func newV2Fixture(t *testing.T) *v2Fixture {
	t.Helper()
	material := make([]byte, 32)
	for i := range material {
		material[i] = byte(i + 1)
	}
	userKey, err := crypto.NewXAes256GcmKey(material, []byte("0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(0x40 + i)
	}
	signingKey, err := crypto.SigningKeyFromSeed(seed, []byte("fedcba9876543210"))
	if err != nil {
		t.Fatal(err)
	}
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := &v2Fixture{userKey: userKey, signingKey: signingKey, priv: priv}
	f.profile = &api.Profile{AccountKeys: f.accountKeys(t, signingKey, priv, 2)}
	return f
}

func (f *v2Fixture) accountKeys(t *testing.T, signingKey *crypto.SigningKey, priv *rsa.PrivateKey, version uint64) *api.AccountKeys {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	wrappedPriv, err := crypto.EncryptBytesWithFormat(der, f.userKey, crypto.FormatPkcs8PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	wrappedSigning, err := crypto.EncryptBytesWithFormat(signingKey.COSEBytes(), f.userKey, crypto.FormatCOSEKey)
	if err != nil {
		t.Fatal(err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	signedPub, err := signingKey.SignPublicKey(0, 0, pubDER)
	if err != nil {
		t.Fatal(err)
	}
	state, err := signingKey.SignSecurityState(version)
	if err != nil {
		t.Fatal(err)
	}
	return &api.AccountKeys{
		SignatureKeyPair: &api.SignatureKeyPair{
			WrappedSigningKey: wrappedSigning.String(),
			VerifyingKey:      base64.StdEncoding.EncodeToString(signingKey.VerifyingKey().COSEBytes()),
		},
		PublicKeyEncryptionKeyPair: &api.PublicKeyEncryptionKeyPair{
			WrappedPrivateKey: wrappedPriv.String(),
			PublicKey:         base64.StdEncoding.EncodeToString(pubDER),
			SignedPublicKey:   base64.StdEncoding.EncodeToString(signedPub),
		},
		SecurityState: &api.SecurityState{
			SecurityState:   base64.StdEncoding.EncodeToString(state),
			SecurityVersion: int(version),
		},
	}
}

func TestVerifyAccountStateV2(t *testing.T) {
	f := newV2Fixture(t)
	st, err := verifyAccountState(f.profile, f.userKey)
	if err != nil {
		t.Fatal(err)
	}
	defer st.zero()
	if !st.v2 || st.securityVersion != 2 || st.privateKey == nil {
		t.Fatalf("state: %+v", st)
	}
}

func TestVerifyAccountStateRejectsTampering(t *testing.T) {
	otherSeed := make([]byte, 32)
	for i := range otherSeed {
		otherSeed[i] = byte(0x80 + i)
	}
	otherSigning, err := crypto.SigningKeyFromSeed(otherSeed, []byte("fedcba9876543210"))
	if err != nil {
		t.Fatal(err)
	}
	otherPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	cases := map[string]func(t *testing.T, f *v2Fixture){
		"missing signature pair": func(_ *testing.T, f *v2Fixture) {
			f.profile.AccountKeys.SignatureKeyPair = nil
		},
		"missing security state": func(_ *testing.T, f *v2Fixture) {
			f.profile.AccountKeys.SecurityState = nil
		},
		"missing signed public key": func(_ *testing.T, f *v2Fixture) {
			f.profile.AccountKeys.PublicKeyEncryptionKeyPair.SignedPublicKey = ""
		},
		"security state signed by another key": func(t *testing.T, f *v2Fixture) {
			state, err := otherSigning.SignSecurityState(2)
			if err != nil {
				t.Fatal(err)
			}
			f.profile.AccountKeys.SecurityState.SecurityState = base64.StdEncoding.EncodeToString(state)
		},
		"unsigned version disagrees": func(_ *testing.T, f *v2Fixture) {
			f.profile.AccountKeys.SecurityState.SecurityVersion = 3
		},
		"signed public key for another private key": func(t *testing.T, f *v2Fixture) {
			ak := f.accountKeys(t, f.signingKey, otherPriv, 2)
			f.profile.AccountKeys.PublicKeyEncryptionKeyPair.SignedPublicKey = ak.PublicKeyEncryptionKeyPair.SignedPublicKey
			f.profile.AccountKeys.PublicKeyEncryptionKeyPair.PublicKey = ak.PublicKeyEncryptionKeyPair.PublicKey
		},
		"verifying key substituted": func(_ *testing.T, f *v2Fixture) {
			f.profile.AccountKeys.SignatureKeyPair.VerifyingKey =
				base64.StdEncoding.EncodeToString(otherSigning.VerifyingKey().COSEBytes())
		},
		"wrapped signing key substituted": func(t *testing.T, f *v2Fixture) {
			ak := f.accountKeys(t, otherSigning, f.priv, 2)
			f.profile.AccountKeys.SignatureKeyPair.WrappedSigningKey = ak.SignatureKeyPair.WrappedSigningKey
		},
	}
	for name, tamper := range cases {
		t.Run(name, func(t *testing.T) {
			f := newV2Fixture(t)
			tamper(t, f)
			st, err := verifyAccountState(f.profile, f.userKey)
			if err == nil {
				st.zero()
				t.Fatal("tampered account state verified")
			}
			if !errors.Is(err, ErrAccountKeysTampered) && !errors.Is(err, ErrAccountKeysInconsistent) {
				t.Fatalf("error = %v", err)
			}
		})
	}
}

func TestVerifyAccountStateVersionMismatch(t *testing.T) {
	f := newV2Fixture(t)
	legacy, err := crypto.GenerateSymmetricKey()
	if err != nil {
		t.Fatal(err)
	}
	// A legacy user key against V2 account keys is a downgrade.
	if _, err := verifyAccountState(f.profile, legacy); !errors.Is(err, ErrAccountKeysInconsistent) {
		t.Fatalf("legacy key, V2 profile: %v", err)
	}
	// V2 fields on a V1 account are inconsistent.
	v1 := &api.Profile{AccountKeys: &api.AccountKeys{SecurityState: &api.SecurityState{SecurityState: "AAAA", SecurityVersion: 2}}}
	if _, err := verifyAccountState(v1, legacy); !errors.Is(err, ErrAccountKeysInconsistent) {
		t.Fatalf("V1 account with security state: %v", err)
	}
	// A V2 account whose server sent no accountKeys opens unverified.
	bare := &api.Profile{}
	der, err := x509.MarshalPKCS8PrivateKey(f.priv)
	if err != nil {
		t.Fatal(err)
	}
	wrapped, err := crypto.EncryptBytesWithFormat(der, f.userKey, crypto.FormatPkcs8PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	s := wrapped.String()
	bare.PrivateKey = &s
	st, err := verifyAccountState(bare, f.userKey)
	if err != nil {
		t.Fatal(err)
	}
	defer st.zero()
	if !st.v2 || st.securityVersion != 0 || st.privateKey == nil {
		t.Fatalf("bare V2 state: %+v", st)
	}
}
