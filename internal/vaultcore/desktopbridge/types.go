// Package desktopbridge is the local link between gv and the GoVault desktop
// app: the app serves its unlocked session to the signed gv binary over a
// user-private socket, and gv asks the app to unlock when needed.
package desktopbridge

import (
	"errors"
	"path/filepath"
	"time"

	"github.com/ch3n4y/govault/internal/vaultcore/store"
)

// ProtocolVersion is the request/response format. A client and server with
// different versions refuse each other.
const ProtocolVersion = 1

// State is the desktop vault's state as the CLI sees it.
type State string

const (
	StateLoggedOut State = "logged-out"
	StateLocked    State = "locked"
	StateUnlocked  State = "unlocked"
)

var (
	// ErrUnavailable means the desktop app is not reachable.
	ErrUnavailable = errors.New("desktopbridge: desktop app is not available")
	// ErrDisabled means the user turned desktop integration off.
	ErrDisabled = errors.New("desktopbridge: desktop integration is disabled")
	// ErrLocked means the desktop vault is locked.
	ErrLocked = errors.New("desktopbridge: desktop vault is locked")
	// ErrLoggedOut means the desktop app has no signed-in account.
	ErrLoggedOut = errors.New("desktopbridge: desktop app is not logged in")
	// ErrDenied means the peer process was not allowed to make the request.
	ErrDenied = errors.New("desktopbridge: request denied")
)

const (
	socketName = "cli-bridge.sock"
	statusName = "cli-bridge.json"
)

// SocketPath is the app's CLI bridge socket in dataDir.
func SocketPath(dataDir string) string { return filepath.Join(dataDir, socketName) }

// StatusPath is the state file the app writes for gv when the app is not
// running (or its socket cannot be reached).
func StatusPath(dataDir string) string { return filepath.Join(dataDir, statusName) }

// Status is the state the app publishes.
type Status struct {
	Enabled    bool      `json:"enabled"`
	State      State     `json:"state"`
	AccountID  string    `json:"accountId,omitempty"`
	Email      string    `json:"email,omitempty"`
	ServerURL  string    `json:"serverUrl,omitempty"`
	Generation uint64    `json:"generation"`
	UpdatedAt  time.Time `json:"updatedAt,omitempty"`
}

// Session is the unlocked session the app hands to gv. UserKey is base64
// in JSON and must be zeroed by the receiver after use. It carries only a
// short-lived access token; the desktop app alone owns the refresh token.
type Session struct {
	Snapshot     store.Snapshot `json:"snapshot"`
	AccessToken  string         `json:"accessToken,omitempty"`
	AccessExpiry time.Time      `json:"accessExpiry,omitempty"`
	UserKey      []byte         `json:"userKey"`
}

// Request is one CLI bridge operation: status, session, token, apply,
// lock or logout. Unlock lets session ask the app to show its unlock/sign-in
// window. Stale asks token for a token other than the rejected one; Snapshot
// carries a CLI write or sync result to the desktop vault.
type Request struct {
	Version  int             `json:"v"`
	Op       string          `json:"op"`
	Unlock   bool            `json:"unlock,omitempty"`
	Stale    string          `json:"stale,omitempty"`
	Snapshot *store.Snapshot `json:"snapshot,omitempty"`
}

// Response answers a request. Error is one of the stable codes below.
type Response struct {
	Version      int       `json:"v"`
	OK           bool      `json:"ok"`
	Error        string    `json:"error,omitempty"`
	Status       Status    `json:"status"`
	Session      *Session  `json:"session,omitempty"`
	AccessToken  string    `json:"accessToken,omitempty"`
	AccessExpiry time.Time `json:"accessExpiry,omitempty"`
}

const (
	ErrCodeDisabled  = "disabled"
	ErrCodeLocked    = "locked"
	ErrCodeLoggedOut = "logged-out"
	ErrCodeDenied    = "denied"
	ErrCodeTimeout   = "timeout"
	ErrCodeBad       = "bad-request"
	ErrCodeVersion   = "version"
	ErrCodeInternal  = "internal"
)
