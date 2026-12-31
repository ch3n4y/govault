package state

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/ch3n4y/govault/internal/vaultcore/api"
	"github.com/ch3n4y/govault/internal/vaultcore/crypto"
)

// sealedKeyID names a key without revealing it, so a save can tell whether
// it encrypts under the key the server copies of an item were sealed with.
func sealedKeyID(key *crypto.SymmetricKey) string {
	raw := key.Bytes()
	defer crypto.ZeroBytes(raw[:])
	sum := sha256.Sum256(raw[:])
	return hex.EncodeToString(sum[:16])
}

// ErrSealedField means an item holds encrypted data GoVault does not know
// and cannot carry to a new key, so the save is refused instead of
// silently dropping or corrupting it.
var ErrSealedField = errors.New("state: this item holds encrypted data GoVault cannot copy to a new key")

// PortableExtra copies metadata for a backup that may be restored under a different key.
func (c *Cipher) PortableExtra(extra map[string]json.RawMessage) (map[string]json.RawMessage, error) {
	return keepSealed(extra, false, c.ProvenSealed)
}

// keepSealed returns the unknown fields to send back with a save.
//
// Under the key they were sealed with they are kept byte for byte. Under
// another key (a clone, an import copy, a move to another key) nothing is
// guessed. A string is dropped only when it is proven old-key ciphertext:
// a type-2 EncString that decrypted, MAC verified, under the old key when
// the item was read (proven, see proveSealed). Every other string that
// parses as an EncString of any type, or could be one of an unknown type,
// makes the save fail with ErrSealedField; it is never deleted. A proven
// string inside an array also fails, since removing it shifts the rest.
// All other values are plaintext and are kept.
func keepSealed(m map[string]json.RawMessage, sameKey bool, proven map[string]bool) (map[string]json.RawMessage, error) {
	if len(m) == 0 {
		return nil, nil
	}
	out := make(map[string]json.RawMessage, len(m))
	for k, v := range m {
		if sameKey {
			out[k] = append(json.RawMessage(nil), v...)
			continue
		}
		kept, keep, err := stripSealed(v, proven)
		if err != nil {
			return nil, fmt.Errorf("%w (field %q)", err, k)
		}
		if keep {
			out[k] = kept
		}
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

// stripSealed removes the proven old-key ciphertext from one JSON value.
// keep is false when the value itself is proven ciphertext.
func stripSealed(raw json.RawMessage, proven map[string]bool) (json.RawMessage, bool, error) {
	var v any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		return nil, false, ErrSealedField
	}
	changed := false
	var strip func(v any, inArray bool) (any, bool, error)
	strip = func(v any, inArray bool) (any, bool, error) {
		switch t := v.(type) {
		case string:
			switch {
			case proven[sealedHash(t)] && inArray:
				return nil, false, fmt.Errorf("%w: a list holds encrypted data", ErrSealedField)
			case proven[sealedHash(t)]:
				changed = true
				return nil, false, nil
			case crypto.ClassifyEncString(t) != crypto.NotEncString:
				return nil, false, fmt.Errorf("%w: it holds data that may be encrypted with another key", ErrSealedField)
			}
			return t, true, nil
		case []any:
			for i, e := range t {
				ne, _, err := strip(e, true)
				if err != nil {
					return nil, false, err
				}
				t[i] = ne
			}
			return t, true, nil
		case map[string]any:
			for k, e := range t {
				ne, keep, err := strip(e, false)
				if err != nil {
					return nil, false, err
				}
				if keep {
					t[k] = ne
				} else {
					delete(t, k)
				}
			}
			return t, true, nil
		}
		return v, true, nil
	}
	nv, keep, err := strip(v, false)
	if err != nil || !keep {
		return nil, false, err
	}
	if !changed {
		return append(json.RawMessage(nil), raw...), true, nil
	}
	out, err := json.Marshal(nv)
	return out, err == nil, err
}

// sealedHash names a ciphertext string without keeping it.
func sealedHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// proveSealed records in proven every string in the unknown fields that is
// a type-2 or type-7 EncString decrypting, authenticated, under key: proof
// that it is ciphertext of this item, which a save under another key may
// drop.
func proveSealed(proven map[string]bool, key *crypto.SymmetricKey, extras ...map[string]json.RawMessage) {
	var walk func(any)
	walk = func(v any) {
		switch t := v.(type) {
		case string:
			if enc, err := crypto.ParseEncString(t); err == nil &&
				(enc.Type == crypto.EncAesCbc256HmacSha256B64 || enc.Type == crypto.EncCOSEEncrypt0B64) {
				if plain, err := crypto.DecryptBytes(enc, key); err == nil {
					crypto.ZeroBytes(plain)
					proven[sealedHash(t)] = true
				}
			}
		case []any:
			for _, e := range t {
				walk(e)
			}
		case map[string]any:
			for _, e := range t {
				walk(e)
			}
		}
	}
	for _, m := range extras {
		for _, raw := range m {
			var v any
			if json.Unmarshal(raw, &v) == nil {
				walk(v)
			}
		}
	}
}

// uriChecksum is the checksum Bitwarden stores with each login URI: the
// base64 SHA-256 of the URI text, encrypted with the cipher key
// (bitwarden/sdk-internal, LoginUriView::generate_checksum).
func uriChecksum(uri string, key *crypto.SymmetricKey) (*string, error) {
	sum := sha256.Sum256([]byte(uri))
	enc, err := crypto.EncryptString(base64.StdEncoding.EncodeToString(sum[:]), key)
	if err != nil {
		return nil, err
	}
	return &enc, nil
}

// boundRefreshToken binds the token to the resolved identity service.
// Older records stored the server base (v2) or just scheme://host (v0).
type boundRefreshToken struct {
	Version int    `json:"v,omitempty"`
	Origin  string `json:"origin"`
	Token   string `json:"token"`
}

const refreshTokenBindingVersion = 3

func identityOrigin(base string) string {
	base = strings.TrimRight(strings.TrimSpace(base), "/")
	e, err := api.ResolveEndpoints(base)
	if err != nil || base == "" {
		return ""
	}
	return serverOrigin(e.Identity)
}

func hostOrigin(serverURL string) string {
	u, err := url.Parse(strings.TrimSpace(serverURL))
	if err != nil || u.Host == "" {
		return ""
	}
	scheme, host, port := strings.ToLower(u.Scheme), strings.ToLower(u.Hostname()), u.Port()
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		port = ""
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port != "" {
		host += ":" + port
	}
	return scheme + "://" + host
}

func serverOrigin(serverURL string) string {
	base := hostOrigin(serverURL)
	if base == "" {
		return ""
	}
	u, err := url.Parse(strings.TrimSpace(serverURL))
	if err != nil {
		return ""
	}
	if p := strings.TrimRight(u.EscapedPath(), "/"); p != "" {
		base += p
	}
	return base
}

// loadRefreshToken returns the refresh token for accountID if it was issued
// by serverURL's resolved identity service. A token from
// GoVault 0.6.1 (stored without a version and without path) is accepted only
// when the trusted keychain sign-in record establishes its exact server base;
// otherwise it takes one fresh sign-in (ErrSignInRequired). No token gives
// api.ErrUnauthorized.
func (s *Service) loadRefreshToken(accountID, serverURL string) (string, error) {
	s.mu.RLock()
	unsaved := s.unsavedRefresh
	s.mu.RUnlock()
	if unsaved != "" {
		return unsaved, nil
	}
	if s.cfg.Secrets == nil {
		return "", api.ErrUnauthorized
	}
	raw, ok, err := s.cfg.Secrets.Get(refreshTokenKeyPrefix + accountID)
	if err != nil {
		return "", err
	}
	if !ok || raw == "" {
		return "", api.ErrUnauthorized
	}
	var bound boundRefreshToken
	if json.Unmarshal([]byte(raw), &bound) != nil || bound.Token == "" {
		return "", ErrSignInRequired
	}
	if bound.Origin == "" {
		return "", ErrServerMismatch
	}
	want := identityOrigin(serverURL)
	if want == "" {
		return "", ErrServerMismatch
	}
	if bound.Version == refreshTokenBindingVersion {
		if bound.Origin != want {
			return "", ErrServerMismatch
		}
		return bound.Token, nil
	}
	// Resolve legacy bindings from the trusted sign-in record, not the snapshot:
	// even bases differing only by an explicit :443 can select different services.
	trusted := s.TrustedServerURL(accountID)
	if trusted == "" {
		return "", ErrSignInRequired
	}
	legacyOrigin := hostOrigin(trusted)
	if bound.Version == 2 {
		legacyOrigin = serverOrigin(trusted)
	} else if bound.Version != 0 {
		return "", ErrSignInRequired
	}
	if legacyOrigin != bound.Origin || identityOrigin(trusted) != want {
		return "", ErrServerMismatch
	}
	return bound.Token, nil
}

func (s *Service) saveRefreshToken(accountID, serverURL, token string) error {
	origin := identityOrigin(serverURL)
	if origin == "" {
		return ErrServerMismatch
	}
	raw, err := json.Marshal(boundRefreshToken{
		Version: refreshTokenBindingVersion,
		Origin:  origin,
		Token:   token,
	})
	if err != nil {
		return err
	}
	return s.cfg.Secrets.Set(refreshTokenKeyPrefix+accountID, string(raw))
}

// boundAccessToken is the access token kept across runs: the identity
// service that issued it and the moment it stops working.
type boundAccessToken struct {
	Version int       `json:"v"`
	Origin  string    `json:"origin"`
	Token   string    `json:"token"`
	Expiry  time.Time `json:"expiry"`
}

// accessTokenRenewMargin is how long before its expiry a kept access token
// stops being used, so a request never starts on one about to expire. The
// CLI renews at the same margin (profile.renewMargin).
const accessTokenRenewMargin = time.Minute

// accessExpiry is when a token the server just issued stops working, from
// its expires_in. A token with no lifetime is not kept.
func accessExpiry(tok *api.TokenResponse) time.Time {
	if tok == nil || tok.ExpiresIn <= 0 {
		return time.Time{}
	}
	return time.Now().Add(time.Duration(tok.ExpiresIn) * time.Second).UTC()
}

// saveAccessToken keeps token for accountID until expiry, bound to the
// identity service serverURL resolves to. Vaultwarden renews an SSO
// session through its identity provider, which answers invalid_grant when
// the provider issued no refresh token, so the token a sign-in obtained is
// the only one the session will get: keeping it lets the next run sync
// until it expires. A token without a lifetime is not kept.
func (s *Service) saveAccessToken(accountID, serverURL, token string, expiry time.Time) error {
	if s.cfg.Secrets == nil || accountID == "" {
		return nil
	}
	origin := identityOrigin(serverURL)
	if token == "" || expiry.IsZero() || origin == "" {
		return s.cfg.Secrets.Delete(accessTokenKeyPrefix + accountID)
	}
	raw, err := json.Marshal(boundAccessToken{
		Version: 1,
		Origin:  origin,
		Token:   token,
		Expiry:  expiry.UTC(),
	})
	if err != nil {
		return err
	}
	return s.cfg.Secrets.Set(accessTokenKeyPrefix+accountID, string(raw))
}

// loadAccessToken returns the kept access token for accountID when it was
// issued by serverURL's identity service and still has time left. A
// missing, unreadable, foreign or expired record is not an error: the
// session simply renews, or asks to sign in again.
func (s *Service) loadAccessToken(accountID, serverURL string) string {
	if s.cfg.Secrets == nil || accountID == "" {
		return ""
	}
	raw, ok, err := s.cfg.Secrets.Get(accessTokenKeyPrefix + accountID)
	if err != nil || !ok || raw == "" {
		return ""
	}
	var bound boundAccessToken
	if json.Unmarshal([]byte(raw), &bound) != nil || bound.Version != 1 || bound.Token == "" {
		return ""
	}
	if want := identityOrigin(serverURL); want == "" || bound.Origin != want {
		return ""
	}
	if !time.Now().Add(accessTokenRenewMargin).Before(bound.Expiry) {
		return ""
	}
	return bound.Token
}
