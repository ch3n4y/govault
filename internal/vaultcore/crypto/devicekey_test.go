package crypto

import (
	"bytes"
	"encoding/base64"
	"testing"
)

// The vectors are produced by Bitwarden's own crypto (PureCrypto from
// @bitwarden/sdk-internal 0.2.0-main.1396): the device key pair as PKCS#8
// and SPKI DER, a 64-byte user key, that key encapsulated to the public key
// as a login approval sends it ("4." RSA-OAEP-SHA1), and the private key
// wrapped with the device key as a trusted device stores it.
const (
	bwDevicePrivateB64 = "MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQDDF4F9TvV2NOHYOyvlgWLkeiAUoeYIgMQzdeq0EHA8M7aqwxHQ+tTBrugjE7M5qRiRpiLRV7I7nrdbIL6RU9cp6RJvMr+fxn+XHUC05ZEhpCSOY30Tw8t7h/H25gt0Kq2Njg4UUKJA05l8GBDVstHwmY6nTwCzq8EUxXB+d+WXveNoMxGDBSpiUlmsduASIwA5wF8PGFQWejj0eRZLtEWQdiBqc7NbHvJERSn9aVVJ/F4oWS9dV6us0USDsFe+37PKSBn15lQMiULLDvVwOPaoZ4XlPkEUhf+vDq2/jAalIRm1UjPSstRWGA/ZVkSdevU0MQ9jSCTjnY997Li/5YrhAgMBAAECggEAbOp2lGq8hx3G6F1AiITPnRbBSkOIlT6uSryOJ7D1t+Z3GKaHD9C5btgjKVIaQRqyaL4DujPngXl+jBWfzqqr+O3yKLqAWMcM/GSMd3GisNFex0+ryJkKxRCEeX687kHVWq3wFk9eBiscCTe2Tlfi9RwFlEp67dP5m4sO3sw5FZknG+C/JcjfPNOJsAlDZZq0/2D0ry+fHH9WaIBSBTTfbwv5grL8c707hTrMzYKfN9Q3e+Nol8eGa/vUwSUbXfum8VYBRWuvy/zo0dD5AKsqwNhhXQ1j/ZDyT/qCEDNbt13HUEnm4xPxTeI4SAaQMjrm3+aQzctS88mBhvjB1zpgAQKBgQDz4dNJ9ixoMcltQFKjZeG8v6d9slfHXiyeoN6NSyyNcqD3VEY/3b8h506BdTr/1cKMqZkqrQYvw9NbR020Hv0d0cOocqEksWhScJNcWJCPOq+KqoJpI/cJ6P65yR5dCcrhljQLLucwcGAe1iXermQvKKpDkqZpvn7HgGOXajRZQQKBgQDMyRGlTdGy1zU5Tnt6OZOABuNBlOupfXTnmcbZdHYcVvV7YO2eNRI8/iBRNZgtPz/zzoy21W28XkyFtMYTE5BExcw2b4EnPe7V/5FEuiaoqryyHdTihrQvHPw1J3PDrAG8GGRwz/CNhc8vC2znu8tlYpzt3338aurbBLZhSS4poQKBgQDoOxP9i+MBXNdXpzaJzYxFNaMCOH8Jo42Nh9YkaX8FOjA5FBDI5BkK6b2B3OXPk/dsBluJnbUUar6qXp2JdTDF4mcT0gPMcvrJ9dT8zIDrQpDB1FfWUp782tckhnTZV2fPpD3uoD0ZjQialIT/JMTVez2WluDMNM94nbM4DbPHgQKBgQCzpAZ4reUwLx0fYjtrIqrDekdMtmhsTAOLTxhilYkunxHE42hOiluvaXXMB2mw93UQWLaThHI49bfG6qd/AIBj8+eKMRJo7ClhTEmQsoNLHktdLFIdTPEvCwwrTKp+kZsL95HUbHSmkSUILcuhFNn93B2xhYYtMVVIP8AFY369QQKBgHUBOekCuju1epkX7BGCmlI34LZMD5EGS/cfBwCmxtE0TjBJZFL+3n6f3Szuc+OUEF0GuN3hNMN3FigMn4qLSLd+TiRIoPsh1bmnXh+yY85q5FmA5Z7PhaHQeZbizPxPezAy6DJZqMvdvTd7jXz6vDtUTAp+RSuEhlVBqOusKdRA"
	bwDevicePublicB64  = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAwxeBfU71djTh2Dsr5YFi5HogFKHmCIDEM3XqtBBwPDO2qsMR0PrUwa7oIxOzOakYkaYi0VeyO563WyC+kVPXKekSbzK/n8Z/lx1AtOWRIaQkjmN9E8PLe4fx9uYLdCqtjY4OFFCiQNOZfBgQ1bLR8JmOp08As6vBFMVwfnfll73jaDMRgwUqYlJZrHbgEiMAOcBfDxhUFno49HkWS7RFkHYganOzWx7yREUp/WlVSfxeKFkvXVerrNFEg7BXvt+zykgZ9eZUDIlCyw71cDj2qGeF5T5BFIX/rw6tv4wGpSEZtVIz0rLUVhgP2VZEnXr1NDEPY0gk452Pfey4v+WK4QIDAQAB"
	bwUserKeyB64       = "c7+md7HCmeTlqXBaIo3aQEH3bD2pGTdR0DGMmCH6yA6wM5Prug1uz+f4kS1TG7p25D7tjJDy/D7DLfsTMUyswQ=="
	bwApprovedKey      = "4.SVkCwtfz6B0eu1njFrk8twNW+OeZl4ktkSkz9VJHTBtITm5e5JR5pr/0Fo0Q6VyDbufLmUqkzzuA3+gGYAiOcMapLqaNNkrpCClQ8sIatofYDGIGrqqgl3AXLF02NsbpywzPVEEqylKNTCqLKmWxX4/ThFks4vXTQSeOhedjgFamWiHeRI9a9ApDOLxKRBFFpmxk5sKEAPT00JddnadsAUwc/fbVd71w2e0T1g5hmrVdUaTrsmosQ+vKDyy2Kq3upBY5vXBamRLMORt/aDuiFHktmz0Snn5oBu4cp2Ck47P0hhAzD2N8zhOXdzI6rBxp/MK1NWdnbl2k5CkTFn0QbQ=="
	bwWrappedPrivate   = "2.evhgZXLmNdukFe+mz8fVKw==|57QFG4V3+3MIOUDEExv47CGVFQPIKqyyTyHpDUamsv0OZVxA+LD5GAZfz3LmDTGOMb0wjuoQf8Sk8S41wFn+Ttm7OM85gHnGG/+ck1BMYqHzF0fsHt8ekHTi385D51bZqvwVctdKl9t0paz/OXU6U+oJVGWFkl1rmJPAfENGC/ZstnIztEh1/45xRsPj47zyAIzjaVJzWFbWwBkud0hKtMuY+UNXFUdUmaXsSagu6ZBnT9QH2m+uHr66Bz5XOLmRuoh57/kCelcI//YSUD5qhIzYZYNBNLag1U3szFq4dHTWg4NXfTVYNnpaTnXe5Uy67OYFj2Y7cdW+MlKd9kE86sXxqdsc/hMR5rGh5APnRjeuiz0l+lI0crEVJQVG1goyNlng8k3NxQYVgtIfMf/H27W2RbRq1RNUFFWcI+x9Mxr7ToDojrxBce99KqjGAIa7Tf9XoqST5sTmxJ9fl5Rjyy7VyiFwxTm76KVPQlVKxjDHE9f/AD1RtMmaBcbiyfYu5c/BXDj+9zjk5HlwzWoiomc3NS0D467sQXmLtL//Yh6GdivPVQVXwQ3/edfHriBhBdNbD80JBPs3xYaz5J/0Jp9LYygnIspy6DwJjczeqD5wRhNzavozaAHPUMhJxHvQewciZRVK7pWu23kj5V5uOun/5Lj2coW9xOoBLcV6GtLFhAAc+hp7cTlg/yk4FLlB883RMIB9yDcsiBTOzuellho9oAZ/enUfGi4sAtc0jORfflSBiZtVQUYjsk/O1BBFxQH0NSD9p9vseckUhLub/W7p4KOXwJPj8Bqhrh+uIE9+sOnXbXWTe8fUEZivz+LC9WPMlb7qB/I39UERxaUTYXdvaSsXnaeLE7E/aY5nmXfGQHC2xKZwaywQ5TmTp5QvCwHXS2+GNLXvkykxA3klrbHcma2BDlGoOPkxijPdDxwgrvEcrbWsvnXuBuVnY4NVKCbRkLi+VZJiQzLPZEuMVF7zEXm/fux/dVime0yeennj7KHE1U9ubjgYELFPhDXGdv38PtD9aqnCS3K2+TClDpHJQgoCaV5SaGLYKW/s4x8IQQyVY4lHMg41DvnZ5QVtjPTg/3Jgq6FMDuYGgACGlrVCeAom/l+Mp0yIWxw8FJXUIHbwVPXuLpFN+4BIpzcTbF70kor6EBFW9pb3JCbzJq5P6+MtvO7RV6f5Y9SORsVoFD1u6xgDTBkd8xm4PtO9fNYl19RnQnp63zPjCtfKvfCBLJllI4bcNoLgLTwudDEwy6r8bJQyw/s6kE30Y4OXTKMm1ZSJSeKKB9eXIlkS9V+xREV6RUr442UhkpDwOWT5Ff0Ls6xuwO90OX+FM3I5kqrd4FmszwQ7IN+xRDu6jUIVzG/nosk6sQrMzdY+fRQZNcNYgm0KxcatPDgd+6/Duxy4ZsgVqd/RJ1jbzfg8H3QTaI0wOwZWDV+pKW/THttc0gYbnAyokzjgcecWMizNtcLldka1CUs02+tUcpocdfkk0PnwbpHmJa4Ruj1jz4UqoVvLh4bM2RSxGBV6FPoBdwp8hQ46t+RY16vcrTt9t7bgnGCLWzZdG+YdwgROcgnRN7ck4oBu5ZV14T8WH3gR5Foy0+yDCQ9Uleabs5BHDcJu/g0FOwhubvVTn5rw7l8=|7loWDj39H8o6Bd8F6nD37JhhR0S0Le1wmbfyMkobNrE="
)

func mustB64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// A login approval carries the user key RSA-OAEP-SHA1 encrypted to the
// requesting device's public key ("4."), which GoVault decrypts with the
// private key it made for the request.
func TestDecryptsBitwardenApprovedUserKey(t *testing.T) {
	priv, err := RSAPrivateKeyFromPKCS8(mustB64(t, bwDevicePrivateB64))
	if err != nil {
		t.Fatal(err)
	}
	enc, err := ParseEncString(bwApprovedKey)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := DecryptRSA(enc, priv)
	if err != nil {
		t.Fatalf("DecryptRSA: %v", err)
	}
	if !bytes.Equal(raw, mustB64(t, bwUserKeyB64)) {
		t.Fatalf("decrypted key = %x, want the fixture user key", raw)
	}
}

// The private key a trusted device stores is the PKCS#8 DER wrapped with
// the device key (AES-256-CBC-HMAC-SHA256, "2."), which GoVault unwraps.
func TestUnwrapsBitwardenDevicePrivateKey(t *testing.T) {
	key, err := SymmetricKeyFromBytes(mustB64(t, bwUserKeyB64))
	if err != nil {
		t.Fatal(err)
	}
	enc, err := ParseEncString(bwWrappedPrivate)
	if err != nil {
		t.Fatal(err)
	}
	der, err := DecryptBytes(enc, key)
	if err != nil {
		t.Fatalf("DecryptBytes: %v", err)
	}
	priv, err := RSAPrivateKeyFromPKCS8(der)
	if err != nil {
		t.Fatalf("RSAPrivateKeyFromPKCS8: %v", err)
	}
	// The unwrapped private key is the one the public key belongs to.
	pub, err := RSAPublicKeyFromSPKI(mustB64(t, bwDevicePublicB64))
	if err != nil {
		t.Fatal(err)
	}
	if priv.N.Cmp(pub.N) != 0 || priv.E != pub.E {
		t.Fatal("the unwrapped private key does not match the device's public key")
	}
}

// What GoVault encrypts for its own device keys round-trips.
func TestDeviceKeyPairRoundTrip(t *testing.T) {
	priv, privateDER, publicDER, err := NewRSAKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	key, err := GenerateSymmetricKey()
	if err != nil {
		t.Fatal(err)
	}
	userKeyBytes := key.Bytes()
	encUserKey, err := EncryptRSA(userKeyBytes[:], &priv.PublicKey, EncRsa2048OaepSha1B64)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseEncString(encUserKey.String())
	if err != nil {
		t.Fatal(err)
	}
	raw, err := DecryptRSA(parsed, priv)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw, userKeyBytes[:]) {
		t.Fatal("the user key did not survive encapsulation")
	}
	wrapped, err := EncryptBytes(privateDER, key)
	if err != nil {
		t.Fatal(err)
	}
	back, err := DecryptBytes(wrapped, key)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(back, privateDER) {
		t.Fatal("the private key did not survive wrapping")
	}
	pub, err := RSAPublicKeyFromSPKI(publicDER)
	if err != nil {
		t.Fatal(err)
	}
	if pub.N.Cmp(priv.N) != 0 {
		t.Fatal("the public key does not belong to the private key")
	}
}
