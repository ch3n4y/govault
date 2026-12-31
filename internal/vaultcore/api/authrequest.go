package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
)

// Auth request types, as Bitwarden's clients send them (AuthRequestType in
// bitwarden/clients).
const (
	// AuthRequestAuthenticateAndUnlock asks another of the user's devices to
	// approve a sign-in on this one.
	AuthRequestAuthenticateAndUnlock = 0
	// AuthRequestUnlock asks only for the user key.
	AuthRequestUnlock = 1
	// AuthRequestAdminApproval asks an organization admin.
	AuthRequestAdminApproval = 2
)

// AuthRequest is the sign-in approval another of the user's devices answers.
// The access code is the requester's secret; the approving device only
// needs the public key, and the user matches the two devices by the
// fingerprint phrase of that key.
type AuthRequest struct {
	Email            string `json:"email"`
	DeviceIdentifier string `json:"deviceIdentifier"`
	PublicKey        string `json:"publicKey"`
	Type             int    `json:"type"`
	AccessCode       string `json:"accessCode"`
}

// AuthRequestResponse is the server's view of an auth request: pending
// while RequestApproved is unset, and carrying the user key encrypted to
// the request's public key once another device approved it.
type AuthRequestResponse struct {
	ID                      string  `json:"id"`
	PublicKey               string  `json:"publicKey"`
	RequestDeviceIdentifier string  `json:"requestDeviceIdentifier"`
	RequestDeviceType       string  `json:"requestDeviceType"`
	RequestDeviceTypeValue  int     `json:"requestDeviceTypeValue"`
	RequestIPAddress        string  `json:"requestIpAddress"`
	Key                     string  `json:"key"`
	CreationDate            string  `json:"creationDate"`
	ResponseDate            *string `json:"responseDate"`
	RequestApproved         *bool   `json:"requestApproved"`
}

// Approved reports a request that was answered with the key.
func (r *AuthRequestResponse) Approved() bool {
	return r != nil && r.RequestApproved != nil && *r.RequestApproved && r.Key != ""
}

// Denied reports a request the user answered without approving it.
func (r *AuthRequestResponse) Denied() bool {
	return r != nil && r.ResponseDate != nil && (r.RequestApproved == nil || !*r.RequestApproved)
}

// CreateAuthRequest asks the account's other devices to approve a sign-in.
// It carries no access token: the email, the device identifier and the
// access code identify the request (bitwarden/server AuthRequestsController,
// Vaultwarden src/api/core/accounts.rs).
func (c *Client) CreateAuthRequest(ctx context.Context, req AuthRequest) (*AuthRequestResponse, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	// The server takes the device from this header to address the push
	// notification the approving devices receive.
	raw, err := c.do(ctx, http.MethodPost, "/api/auth-requests", "application/json", "",
		map[string]string{"Device-Identifier": req.DeviceIdentifier}, body)
	if err != nil {
		return nil, err
	}
	var resp AuthRequestResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// AuthRequest reads an auth request with the session's access token, as the
// device that asked for approval does while it waits.
func (c *Client) AuthRequest(ctx context.Context, accessToken, id string) (*AuthRequestResponse, error) {
	raw, err := c.do(ctx, http.MethodGet, "/api/auth-requests/"+url.PathEscape(id), "", accessToken, nil, nil)
	if err != nil {
		return nil, err
	}
	var resp AuthRequestResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// DeviceKeys are a trusted device's keys: the user key encrypted to the
// device's public key, and the device key pair, its public key encrypted
// with the user key and its private key with the device key.
type DeviceKeys struct {
	EncryptedUserKey    string `json:"encryptedUserKey"`
	EncryptedPublicKey  string `json:"encryptedPublicKey"`
	EncryptedPrivateKey string `json:"encryptedPrivateKey"`
}

// PutDeviceKeys registers this device's trusted-device keys, so the server
// can hand them back at the next SSO sign-in (bitwarden/server
// DevicesController, Vaultwarden src/api/core/accounts.rs).
func (c *Client) PutDeviceKeys(ctx context.Context, accessToken, deviceID string, keys DeviceKeys) error {
	body, err := json.Marshal(keys)
	if err != nil {
		return err
	}
	_, err = c.do(ctx, http.MethodPut, "/api/devices/"+url.PathEscape(deviceID)+"/keys", "application/json", accessToken, nil, body)
	return err
}

// DeviceID returns the device identifier this client signs in as.
func (c *Client) DeviceID() string { return c.deviceID }
