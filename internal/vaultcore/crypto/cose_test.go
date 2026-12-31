package crypto

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

func seqKey(start byte) *SymmetricKey {
	raw := make([]byte, 64)
	for i := range raw {
		raw[i] = start + byte(i)
	}
	k, err := SymmetricKeyFromBytes(raw)
	if err != nil {
		panic(err)
	}
	return k
}

func coseKey(alg SymmetricKeyAlgorithm, fill byte) *SymmetricKey {
	k := &SymmetricKey{alg: alg}
	for i := range k.Enc {
		k.Enc[i] = fill + byte(i)
	}
	for i := range k.keyID {
		k.keyID[i] = fill + 100 + byte(i)
	}
	return k
}

// C2SP XAES-256-GCM test vectors (https://c2sp.org/XAES-256-GCM).
func TestXAESKnownAnswers(t *testing.T) {
	nonce := []byte("ABCDEFGHIJKLMNOPQRSTUVWX")
	cases := []struct {
		keyFill byte
		aad     string
		wantCT  string
	}{
		{0x01, "", "ce546ef63c9cc60765923609b33a9a1974e96e52daf2fcf7075e2271"},
		{0x03, "c2sp.org/XAES-256-GCM", "986ec1832593df5443a179437fd083bf3fdb41abd740a21f71eb769d"},
	}
	for _, c := range cases {
		key := bytes.Repeat([]byte{c.keyFill}, 32)
		ct, err := xaesSeal(key, nonce, []byte("XAES-256-GCM"), []byte(c.aad))
		if err != nil {
			t.Fatalf("xaesSeal: %v", err)
		}
		want, _ := hex.DecodeString(c.wantCT)
		if !bytes.Equal(ct, want) {
			t.Errorf("key %02x aad %q: ct = %x, want %x", c.keyFill, c.aad, ct, want)
		}
		pt, err := xaesOpen(key, nonce, ct, []byte(c.aad))
		if err != nil || string(pt) != "XAES-256-GCM" {
			t.Errorf("xaesOpen = %q, %v", pt, err)
		}
		if _, err := xaesOpen(key, nonce, ct, []byte("wrong")); err == nil {
			t.Errorf("xaesOpen with wrong AAD succeeded")
		}
	}
}

// Bitwarden SDK AES-256-CBC-HMAC-SHA256 AEAD test vector
// (bitwarden-crypto/src/hazmat/symmetric_encryption/aes256_cbc_hmac_sha256_aead.rs).
func TestCbcHmacAeadKnownAnswer(t *testing.T) {
	key := seqKey(0)
	nonce := make([]byte, 16)
	for i := range nonce {
		nonce[i] = byte(i)
	}
	want := []byte{
		111, 16, 33, 143, 207, 253, 106, 89, 58, 52, 145, 240, 140, 213, 149, 83, 168, 188, 122,
		57, 130, 28, 35, 182, 114, 227, 215, 250, 175, 182, 169, 102, 33, 159, 62, 224, 104, 214,
		248, 153, 248, 63, 219, 206, 228, 17, 93, 110, 14, 150, 81, 139, 74, 235, 115, 206, 113,
		115, 220, 197, 18, 206, 252, 198,
	}
	pt, err := cbcHmacAeadOpen(key, nonce, want, []byte("Bitwarden SDK test vector associated data"))
	if err != nil || string(pt) != "Bitwarden SDK test vector" {
		t.Fatalf("cbcHmacAeadOpen = %q, %v", pt, err)
	}
	ct, err := cbcHmacAeadSeal(key, nonce, []byte("Bitwarden SDK test vector"),
		[]byte("Bitwarden SDK test vector associated data"))
	if err != nil {
		t.Fatalf("cbcHmacAeadSeal: %v", err)
	}
	if !bytes.Equal(ct, want) {
		t.Errorf("sealed = %v, want %v", ct, want)
	}
}

// The SDK's type 7 AES-256-CBC-HMAC EncString vector decrypts under the
// legacy key, proving the COSE framing, AAD, thumbprint key ID, and UTF-8
// unpadding all match.
func TestType7CbcHmacVector(t *testing.T) {
	key := seqKey(0)
	pt, err := DecryptString(sdkType7CbcHmac, key)
	if err != nil {
		t.Fatalf("DecryptString: %v", err)
	}
	if pt != "Type 7 AES-256-CBC-HMAC test vector" {
		t.Errorf("plaintext = %q", pt)
	}
	enc, err := ParseEncString(sdkType7CbcHmac)
	if err != nil {
		t.Fatalf("ParseEncString: %v", err)
	}
	if enc.String() != sdkType7CbcHmac {
		t.Errorf("round trip = %q", enc.String())
	}
	if ClassifyEncString(sdkType7CbcHmac) != IsEncString {
		t.Errorf("ClassifyEncString != IsEncString")
	}
	// A different legacy key has a different derived key ID.
	if _, err := DecryptString(sdkType7CbcHmac, seqKey(1)); !errors.Is(err, ErrWrongKeyID) {
		t.Errorf("wrong key error = %v, want ErrWrongKeyID", err)
	}
}

func TestCOSEKeyRoundTrip(t *testing.T) {
	for _, alg := range []SymmetricKeyAlgorithm{AlgXChaCha20Poly1305, AlgXAes256Gcm, AlgAes256Gcm} {
		k := coseKey(alg, 7)
		raw := k.Bytes()
		if len(raw) <= 64 {
			t.Fatalf("alg %d: encoded length %d, want > 64", alg, len(raw))
		}
		back, err := SymmetricKeyFromBytes(raw)
		if err != nil {
			t.Fatalf("alg %d: FromBytes: %v", alg, err)
		}
		if !k.Equal(back) || back.Algorithm() != alg {
			t.Errorf("alg %d: round trip mismatch", alg)
		}
		if !bytes.Equal(back.Bytes(), raw) {
			t.Errorf("alg %d: encoding not stable", alg)
		}
	}
	legacy := seqKey(3)
	back, err := SymmetricKeyFromBytes(legacy.Bytes())
	if err != nil || !legacy.Equal(back) || len(legacy.Bytes()) != 64 {
		t.Errorf("legacy round trip: %v", err)
	}
	// The legacy key's COSE form parses back to the same legacy key.
	fromCOSE, err := SymmetricKeyFromCOSEKey(legacy.coseKeyBytes())
	if err != nil || !legacy.Equal(fromCOSE) || fromCOSE.IsCOSE() {
		t.Errorf("legacy COSE form: %v", err)
	}
	for _, n := range []int{0, 16, 32, 63, 65} {
		if _, err := SymmetricKeyFromBytes(make([]byte, n)); err == nil {
			t.Errorf("FromBytes(%d bytes) succeeded", n)
		}
	}
}

func TestType7EncryptDecrypt(t *testing.T) {
	for _, alg := range []SymmetricKeyAlgorithm{AlgXChaCha20Poly1305, AlgXAes256Gcm} {
		key := coseKey(alg, 11)
		for _, plain := range []string{"", "a", strings.Repeat("x", 31), strings.Repeat("y", 32), strings.Repeat("z", 100)} {
			enc, err := EncryptString(plain, key)
			if err != nil {
				t.Fatalf("alg %d: EncryptString: %v", alg, err)
			}
			if !strings.HasPrefix(enc, "7.") {
				t.Fatalf("alg %d: EncString = %q, want type 7", alg, enc)
			}
			// UTF-8 content pads to a 32-byte block; with the 16-byte
			// tag the ciphertext is a multiple of 32 plus 16.
			parsed, _ := ParseEncString(enc)
			msg, err := parseCOSEEncrypt0(parsed.COSE)
			if err != nil {
				t.Fatal(err)
			}
			want := 32*(1+len(plain)/32) + 16
			if len(msg.ciphertext) != want {
				t.Errorf("alg %d len %d: ciphertext %d bytes, want %d", alg, len(plain), len(msg.ciphertext), want)
			}
			back, err := DecryptString(enc, key)
			if err != nil || back != plain {
				t.Errorf("alg %d len %d: round trip = %q, %v", alg, len(plain), back, err)
			}
		}
		// Wrong key ID and wrong algorithm both fail closed.
		enc, _ := EncryptString("secret", key)
		other := coseKey(alg, 99)
		if _, err := DecryptString(enc, other); !errors.Is(err, ErrWrongKeyID) {
			t.Errorf("alg %d: wrong key error = %v", alg, err)
		}
		otherAlg := AlgXAes256Gcm
		if alg == AlgXAes256Gcm {
			otherAlg = AlgXChaCha20Poly1305
		}
		sameID := coseKey(otherAlg, 11)
		sameID.keyID = key.keyID
		if _, err := DecryptString(enc, sameID); !errors.Is(err, ErrWrongKeyType) {
			t.Errorf("alg %d: wrong algorithm error = %v", alg, err)
		}
		// Tampering fails authentication.
		parsed, _ := ParseEncString(enc)
		parsed.COSE[len(parsed.COSE)-1] ^= 1
		if _, err := DecryptBytes(parsed, key); err == nil {
			t.Errorf("alg %d: tampered ciphertext decrypted", alg)
		}
	}
	// A legacy key never writes type 7, and a COSE key never writes type 2.
	enc, err := EncryptString("x", seqKey(5))
	if err != nil || !strings.HasPrefix(enc, "2.") {
		t.Errorf("legacy EncryptString = %q, %v", enc, err)
	}
	// AES-256-GCM keys do not encrypt EncStrings.
	if _, err := EncryptBytes([]byte("x"), coseKey(AlgAes256Gcm, 1)); !errors.Is(err, ErrWrongKeyType) {
		t.Errorf("A256GCM EncryptBytes error = %v", err)
	}
}

func TestWrapUnwrapMatrix(t *testing.T) {
	wrappers := map[string]*SymmetricKey{
		"legacy":  seqKey(21),
		"xchacha": coseKey(AlgXChaCha20Poly1305, 31),
		"xaes":    coseKey(AlgXAes256Gcm, 41),
	}
	wrapped := map[string]*SymmetricKey{
		"legacy":  seqKey(51),
		"xchacha": coseKey(AlgXChaCha20Poly1305, 61),
		"xaes":    coseKey(AlgXAes256Gcm, 71),
	}
	for wname, wrapping := range wrappers {
		for kname, key := range wrapped {
			enc, err := WrapKey(wrapping, key)
			if err != nil {
				t.Fatalf("wrap %s under %s: %v", kname, wname, err)
			}
			wantType := EncCOSEEncrypt0B64
			if wname == "legacy" {
				wantType = EncAesCbc256HmacSha256B64
			}
			if enc.Type != wantType {
				t.Errorf("wrap %s under %s: type %d, want %d", kname, wname, enc.Type, wantType)
			}
			back, err := UnwrapKey(wrapping, enc)
			if err != nil {
				t.Fatalf("unwrap %s under %s: %v", kname, wname, err)
			}
			if !key.Equal(back) {
				t.Errorf("unwrap %s under %s: key mismatch", kname, wname)
			}
		}
	}
	// A key without the wrap operation cannot wrap; without unwrap, cannot unwrap.
	restricted := coseKey(AlgXAes256Gcm, 81)
	restricted.ops = []int{keyOpEncrypt, keyOpDecrypt}
	if _, err := WrapKey(restricted, seqKey(1)); !errors.Is(err, ErrKeyOperationNotSupported) {
		t.Errorf("restricted WrapKey error = %v", err)
	}
	enc, _ := WrapKey(coseKey(AlgXAes256Gcm, 81), seqKey(1))
	if _, err := UnwrapKey(restricted, enc); !errors.Is(err, ErrKeyOperationNotSupported) {
		t.Errorf("restricted UnwrapKey error = %v", err)
	}
	// Non-key content does not unwrap.
	enc, _ = EncryptBytes([]byte("not a key"), wrappers["xaes"])
	if _, err := UnwrapKey(wrappers["xaes"], enc); err == nil {
		t.Errorf("UnwrapKey of octet-stream content succeeded")
	}
}

func TestBufferType7(t *testing.T) {
	key := coseKey(AlgXAes256Gcm, 13)
	buf, err := EncryptBuffer([]byte("attachment"), key)
	if err != nil {
		t.Fatal(err)
	}
	if buf[0] != 7 {
		t.Fatalf("buffer type = %d, want 7", buf[0])
	}
	pt, err := DecryptBuffer(buf, key)
	if err != nil || string(pt) != "attachment" {
		t.Errorf("DecryptBuffer = %q, %v", pt, err)
	}
	if _, err := DecryptBuffer(buf, seqKey(1)); err == nil {
		t.Errorf("DecryptBuffer with legacy key succeeded")
	}
	if _, err := DecryptBuffer([]byte{0, 1, 2}, key); err == nil {
		t.Errorf("DecryptBuffer type 0 succeeded")
	}
}

// The SDK's signed security state verifies against its verifying key.
func TestSignedSecurityStateVector(t *testing.T) {
	vkRaw, err := base64.StdEncoding.DecodeString(sdkVerifyingKey)
	if err != nil {
		t.Fatal(err)
	}
	vk, err := ParseVerifyingKey(vkRaw)
	if err != nil {
		t.Fatalf("ParseVerifyingKey: %v", err)
	}
	if !bytes.Equal(vk.COSEBytes(), vkRaw) {
		t.Errorf("verifying key encoding not stable")
	}
	stateRaw, err := base64.StdEncoding.DecodeString(sdkSignedSecurityState)
	if err != nil {
		t.Fatal(err)
	}
	version, err := vk.VerifySecurityState(stateRaw)
	if err != nil {
		t.Fatalf("VerifySecurityState: %v", err)
	}
	if version != 2 {
		t.Errorf("version = %d, want 2", version)
	}
	// The wrong namespace and a tampered signature both fail.
	if _, err := vk.VerifySignedObject(stateRaw, NamespaceSignedPublicKey); err == nil {
		t.Errorf("security state verified as signed public key")
	}
	tampered := append([]byte(nil), stateRaw...)
	tampered[len(tampered)-1] ^= 1
	if _, err := vk.VerifySecurityState(tampered); !errors.Is(err, ErrInvalidSignature) {
		t.Errorf("tampered state error = %v", err)
	}
}

func TestSigningKeyRoundTrip(t *testing.T) {
	sk, err := GenerateSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	defer sk.Zero()
	back, err := ParseSigningKey(sk.COSEBytes())
	if err != nil {
		t.Fatalf("ParseSigningKey: %v", err)
	}
	defer back.Zero()
	if back.KeyID() != sk.KeyID() || !bytes.Equal(back.COSEBytes(), sk.COSEBytes()) {
		t.Errorf("signing key round trip mismatch")
	}
	state, err := sk.SignSecurityState(2)
	if err != nil {
		t.Fatal(err)
	}
	version, err := sk.VerifyingKey().VerifySecurityState(state)
	if err != nil || version != 2 {
		t.Errorf("own security state = %d, %v", version, err)
	}
	spk, err := sk.SignPublicKey(0, 0, []byte("spki"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := sk.VerifyingKey().VerifySignedPublicKey(spk)
	if err != nil || got.Algorithm != 0 || got.ContentFormat != 0 || string(got.PublicKey) != "spki" {
		t.Errorf("signed public key = %+v, %v", got, err)
	}
}
