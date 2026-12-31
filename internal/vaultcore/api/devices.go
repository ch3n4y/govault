package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
)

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

// PostDeviceTrustLoss tells the server that this device still holds a
// device key while the server has none for it, so the server drops any
// keys it still keeps for the device. Device-Identifier names the device
// (bitwarden/server DevicesController, Vaultwarden src/api/core/accounts.rs).
func (c *Client) PostDeviceTrustLoss(ctx context.Context, accessToken, deviceID string) error {
	_, err := c.do(ctx, http.MethodPost, "/api/devices/lost-trust", "", accessToken,
		map[string]string{"Device-Identifier": deviceID}, nil)
	return err
}

// DeviceID returns the device identifier this client signs in as.
func (c *Client) DeviceID() string { return c.deviceID }
