package fakeserver

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/ch3n4y/govault/internal/vaultcore/crypto"
)

// deviceKeysRecord is what a device registered with
// PUT /api/devices/{id}/keys, the trusted-device keys Bitwarden stores.
type deviceKeysRecord struct {
	encryptedUserKey    string
	encryptedPublicKey  string
	encryptedPrivateKey string
}

// authRequestRecord is one login approval another device answers.
type authRequestRecord struct {
	id         string
	email      string
	deviceID   string
	publicKey  string
	accessCode string
	approved   bool
	key        string
}

func (r *authRequestRecord) toJSON() obj {
	out := obj{
		"id": r.id, "publicKey": r.publicKey,
		"requestDeviceIdentifier": r.deviceID, "requestDeviceType": "LinuxDesktop", "requestDeviceTypeValue": 8,
		"requestIpAddress": "127.0.0.1", "key": nil,
		"creationDate": "2026-01-01T00:00:00Z", "responseDate": nil, "requestApproved": false,
		"object": "auth-request",
	}
	if r.approved {
		out["key"] = r.key
		out["requestApproved"] = true
		out["responseDate"] = "2026-01-01T00:00:01Z"
	}
	return out
}

// addTrustedDeviceOption answers Trusted Device Encryption in an SSO token,
// as Vaultwarden's build_token_user_decryption_options does: another device
// can approve this one, and a device that was approved before gets the
// keys that unlock the vault without the master password.
func (s *Server) addTrustedDeviceOption(resp obj, deviceID string, approvingDevice bool) {
	opts, ok := resp["UserDecryptionOptions"].(obj)
	if !ok {
		return
	}
	trusted := obj{
		"HasAdminApproval":                 false,
		"HasLoginApprovingDevice":          approvingDevice,
		"HasManageResetPasswordPermission": false,
		"IsTdeOffboarding":                 false,
	}
	s.mu.Lock()
	keys, trustedDevice := s.deviceKeys[deviceID]
	s.mu.Unlock()
	if trustedDevice {
		trusted["EncryptedUserKey"] = keys.encryptedUserKey
		trusted["EncryptedPrivateKey"] = keys.encryptedPrivateKey
	}
	opts["TrustedDeviceOption"] = trusted
	resp["UserDecryptionOptions"] = opts
}

// createAuthRequest serves POST /api/auth-requests: the unauthenticated
// call a device makes to ask the user's other devices for approval.
func (s *Server) createAuthRequest(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Email            string `json:"email"`
		DeviceIdentifier string `json:"deviceIdentifier"`
		PublicKey        string `json:"publicKey"`
		AccessCode       string `json:"accessCode"`
		Type             int    `json:"type"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, 400, obj{"message": "Invalid request"})
		return
	}
	if !strings.EqualFold(body.Email, s.email) || body.DeviceIdentifier == "" || body.PublicKey == "" || body.AccessCode == "" {
		writeJSON(w, 400, obj{"message": "AuthRequest doesn't exist", "validationErrors": obj{"": []string{"User not found"}}})
		return
	}
	// The approving device encrypts the user key to this public key, so it
	// has to be an RSA SPKI key.
	if der, err := base64.StdEncoding.DecodeString(body.PublicKey); err != nil {
		writeJSON(w, 400, obj{"message": "Invalid public key"})
		return
	} else if _, err := crypto.RSAPublicKeyFromSPKI(der); err != nil {
		writeJSON(w, 400, obj{"message": "Invalid public key"})
		return
	}
	s.mu.Lock()
	s.authRequestSeq++
	rec := &authRequestRecord{
		id: "auth-request-" + strconv.Itoa(s.authRequestSeq), email: body.Email,
		deviceID: body.DeviceIdentifier, publicKey: body.PublicKey, accessCode: body.AccessCode,
	}
	s.authRequests[rec.id] = rec
	out := rec.toJSON()
	s.mu.Unlock()
	writeJSON(w, 200, out)
}

// getAuthRequest serves GET /api/auth-requests/{id}, the authenticated read
// the waiting device makes.
func (s *Server) getAuthRequest(w http.ResponseWriter, id string) {
	s.mu.Lock()
	rec, ok := s.authRequests[id]
	var out obj
	if ok {
		out = rec.toJSON()
	}
	s.mu.Unlock()
	if !ok {
		writeJSON(w, 404, obj{"message": "Not found."})
		return
	}
	writeJSON(w, 200, out)
}

// putDeviceKeys serves PUT /api/devices/{id}/keys, which stores a trusted
// device's keys.
func (s *Server) putDeviceKeys(w http.ResponseWriter, r *http.Request, deviceID string) {
	var body struct {
		EncryptedUserKey    string `json:"encryptedUserKey"`
		EncryptedPublicKey  string `json:"encryptedPublicKey"`
		EncryptedPrivateKey string `json:"encryptedPrivateKey"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil ||
		body.EncryptedUserKey == "" || body.EncryptedPublicKey == "" || body.EncryptedPrivateKey == "" {
		writeJSON(w, 400, obj{"message": "Invalid device keys"})
		return
	}
	s.mu.Lock()
	s.deviceKeys[deviceID] = deviceKeysRecord{
		encryptedUserKey:    body.EncryptedUserKey,
		encryptedPublicKey:  body.EncryptedPublicKey,
		encryptedPrivateKey: body.EncryptedPrivateKey,
	}
	s.mu.Unlock()
	writeJSON(w, 200, obj{"id": deviceID, "object": "device"})
}

// ApproveAuthRequest approves a pending auth request the way another of the
// user's devices does: the fixture account's user key encrypted to the
// request's public key ("4." RSA-OAEP-SHA1).
func (s *Server) ApproveAuthRequest(id string) error {
	s.mu.Lock()
	rec, ok := s.authRequests[id]
	s.mu.Unlock()
	if !ok {
		return errors.New("fakeserver: no such auth request")
	}
	der, err := base64.StdEncoding.DecodeString(rec.publicKey)
	if err != nil {
		return err
	}
	pub, err := crypto.RSAPublicKeyFromSPKI(der)
	if err != nil {
		return err
	}
	userKey := s.keys.userKey.Bytes()
	defer crypto.ZeroBytes(userKey[:])
	enc, err := crypto.EncryptRSA(userKey[:], pub, crypto.EncRsa2048OaepSha1B64)
	if err != nil {
		return err
	}
	s.mu.Lock()
	rec.approved = true
	rec.key = enc.String()
	s.mu.Unlock()
	return nil
}

// DenyAuthRequest answers a pending auth request with a denial: the server
// deletes it, as Bitwarden's and Vaultwarden's do.
func (s *Server) DenyAuthRequest(id string) {
	s.mu.Lock()
	delete(s.authRequests, id)
	s.mu.Unlock()
}

// AuthRequestCount returns how many auth requests were created.
func (s *Server) AuthRequestCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.authRequestSeq
}

// DeviceKeysRegistered reports whether deviceID registered its
// trusted-device keys.
func (s *Server) DeviceKeysRegistered(deviceID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.deviceKeys[deviceID]
	return ok
}

// postDeviceTrustLoss serves POST /api/devices/lost-trust: the device tells
// the server it still holds a device key while the server has none for it,
// so the server drops any keys it kept. Vaultwarden takes no body and reads
// the device from the Device-Identifier header.
func (s *Server) postDeviceTrustLoss(w http.ResponseWriter, r *http.Request) {
	deviceID := r.Header.Get("Device-Identifier")
	s.mu.Lock()
	s.trustLosses++
	if deviceID != "" {
		delete(s.deviceKeys, deviceID)
	}
	s.mu.Unlock()
	w.WriteHeader(200)
}

// DeviceTrustLosses returns how many lost-trust reports the server received.
func (s *Server) DeviceTrustLosses() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.trustLosses
}

// ForgetDeviceKeys drops the trusted-device keys the server keeps for
// deviceID, as if it had lost track of them.
func (s *Server) ForgetDeviceKeys(deviceID string) {
	s.mu.Lock()
	delete(s.deviceKeys, deviceID)
	s.mu.Unlock()
}
