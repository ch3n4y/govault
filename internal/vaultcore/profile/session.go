package profile

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"

	"github.com/ch3n4y/govault/internal/vaultcore/api"
	"github.com/ch3n4y/govault/internal/vaultcore/crypto"
)

const (
	sessionInfo        = "govault-cli session v1"
	sessionFileVersion = 2
	maxSessionRecords  = 8
)

// sessionBinding is what a session record is valid for. It is the
// authenticated data of the sealed user key.
type sessionBinding struct {
	Version    int           `json:"version"`
	ProfileID  string        `json:"profileId"`
	AccountID  string        `json:"accountId"`
	LoginID    string        `json:"loginId"`
	Endpoints  api.Endpoints `json:"endpoints"`
	Generation uint64        `json:"generation"`
}

type sessionRecord struct {
	sessionBinding
	Sealed []byte `json:"sealed"`
}

type sessionRecordsFile struct {
	Version int             `json:"version"`
	Records []sessionRecord `json:"records"`
}

func bindingFor(ps *profileState, acct *accountState, generation uint64) sessionBinding {
	return sessionBinding{
		Version:    formatVersion,
		ProfileID:  ps.ProfileID,
		AccountID:  acct.AccountID,
		LoginID:    acct.LoginID,
		Endpoints:  acct.Endpoints,
		Generation: generation,
	}
}

func (p *Profile) readSessionRecords() ([]sessionRecord, error) {
	raw, err := os.ReadFile(p.path(sessionFile))
	if err != nil {
		return nil, err
	}
	var file sessionRecordsFile
	if err := json.Unmarshal(raw, &file); err != nil {
		return nil, err
	}
	if file.Version == sessionFileVersion {
		return file.Records, nil
	}
	// Version 1 held one sessionRecord directly.
	var single sessionRecord
	if err := json.Unmarshal(raw, &single); err != nil {
		return nil, err
	}
	if len(single.Sealed) == 0 {
		return nil, nil
	}
	return []sessionRecord{single}, nil
}

func (p *Profile) writeSessionRecords(records []sessionRecord) error {
	return writeJSON(p.path(sessionFile), sessionRecordsFile{Version: sessionFileVersion, Records: records})
}

// newSession seals userKey under a fresh random secret and writes the
// record for generation; it returns the secret, which is never stored.
// Records for the same binding are kept (bounded), so concurrent CLI
// processes importing the same desktop session do not invalidate each
// other's session key; records for any other generation/account are
// dropped. The caller holds the state lock exclusively.
func (p *Profile) newSession(ps *profileState, acct *accountState, generation uint64, userKey *crypto.SymmetricKey) (string, error) {
	var secret [64]byte
	if _, err := rand.Read(secret[:]); err != nil {
		return "", err
	}
	defer crypto.ZeroBytes(secret[:])
	key, err := crypto.SealKey(secret[:], sessionInfo)
	if err != nil {
		return "", err
	}
	defer crypto.ZeroBytes(key[:])
	binding := bindingFor(ps, acct, generation)
	ad, err := json.Marshal(binding)
	if err != nil {
		return "", err
	}
	raw := userKey.Bytes()
	sealed, err := crypto.Seal(key, raw[:], ad)
	crypto.ZeroBytes(raw[:])
	if err != nil {
		return "", err
	}
	var records []sessionRecord
	if existing, err := p.readSessionRecords(); err == nil {
		for _, rec := range existing {
			if rec.sessionBinding == binding && len(rec.Sealed) > 0 {
				records = append(records, rec)
			}
		}
	}
	if len(records) >= maxSessionRecords {
		records = records[len(records)-maxSessionRecords+1:]
	}
	records = append(records, sessionRecord{sessionBinding: binding, Sealed: sealed})
	if err := p.writeSessionRecords(records); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(secret[:]), nil
}

// openSession returns the user key the session key unlocks, or ErrLocked
// when the key is missing, wrong, or from an earlier session.
func (p *Profile) openSession(ps *profileState, acct *accountState, sessionKey string) (*crypto.SymmetricKey, error) {
	if sessionKey == "" {
		return nil, ErrLocked
	}
	secret, err := base64.StdEncoding.DecodeString(sessionKey)
	if err != nil || len(secret) != 64 {
		return nil, ErrLocked
	}
	defer crypto.ZeroBytes(secret)
	records, err := p.readSessionRecords()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrLocked
		}
		return nil, err
	}
	want := bindingFor(ps, acct, ps.Generation)
	key, err := crypto.SealKey(secret, sessionInfo)
	if err != nil {
		return nil, err
	}
	defer crypto.ZeroBytes(key[:])
	ad, err := json.Marshal(want)
	if err != nil {
		return nil, err
	}
	for _, rec := range records {
		if rec.sessionBinding != want || len(rec.Sealed) == 0 {
			continue
		}
		raw, err := crypto.Open(key, rec.Sealed, ad)
		if err != nil {
			continue
		}
		keyOut, err := crypto.SymmetricKeyFromBytes(raw)
		crypto.ZeroBytes(raw)
		if err != nil {
			return nil, ErrLocked
		}
		return keyOut, nil
	}
	return nil, ErrLocked
}

// RandomSessionKey is a key in the session format that unlocks nothing,
// which `login --apikey` prints as Bitwarden's does.
func RandomSessionKey() string {
	var b [64]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return base64.StdEncoding.EncodeToString(b[:])
}
