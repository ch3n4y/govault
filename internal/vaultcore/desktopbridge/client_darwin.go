//go:build darwin

package desktopbridge

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"time"

	"github.com/ch3n4y/govault/internal/vaultcore/store"
)

// Client talks to the desktop app's bridge socket.
type Client struct {
	Path string
	// VerifyServer checks the connected app; nil uses VerifyServerPeer.
	VerifyServer func(fd int) error
	// DialTimeout bounds connecting; zero uses two seconds.
	DialTimeout time.Duration
}

// Do sends one request and returns the app's response. timeout bounds the
// whole exchange.
func (c *Client) Do(req Request, timeout time.Duration) (Response, error) {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	dial := c.DialTimeout
	if dial <= 0 {
		dial = 2 * time.Second
	}
	if err := checkPrivateSocket(c.Path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Response{}, fmt.Errorf("%w: %v", ErrUnavailable, err)
		}
		return Response{}, fmt.Errorf("%w: %v", ErrDenied, err)
	}
	conn, err := net.DialTimeout("unix", c.Path, dial)
	if err != nil {
		return Response{}, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if uc, ok := conn.(*net.UnixConn); ok {
		verify := c.VerifyServer
		if verify == nil {
			verify = VerifyServerPeer
		}
		raw, err := uc.SyscallConn()
		if err != nil {
			return Response{}, err
		}
		var verifyErr error
		if err := raw.Control(func(fd uintptr) { verifyErr = verify(int(fd)) }); err != nil || verifyErr != nil {
			return Response{}, fmt.Errorf("%w: %v", ErrDenied, verifyErr)
		}
	}
	req.Version = ProtocolVersion
	if err := json.NewEncoder(conn).Encode(req); err != nil {
		return Response{}, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	var resp Response
	if err := json.NewDecoder(io.LimitReader(conn, 256<<20)).Decode(&resp); err != nil {
		return Response{}, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	if resp.Version != ProtocolVersion {
		return Response{}, fmt.Errorf("%w: unsupported protocol version %d", ErrUnavailable, resp.Version)
	}
	if !resp.OK {
		switch resp.Error {
		case ErrCodeDisabled:
			return resp, ErrDisabled
		case ErrCodeLocked:
			return resp, ErrLocked
		case ErrCodeLoggedOut:
			return resp, ErrLoggedOut
		case ErrCodeDenied:
			return resp, ErrDenied
		case ErrCodeTimeout:
			return resp, ErrUnavailable
		default:
			return resp, fmt.Errorf("%w: %s", ErrUnavailable, resp.Error)
		}
	}
	return resp, nil
}

// Status asks the running app for its state.
func (c *Client) Status() (Status, error) {
	resp, err := c.Do(Request{Op: "status"}, 3*time.Second)
	return resp.Status, err
}

// Token asks the app for a current access token, refreshing through the
// app's own credential management when stale was rejected.
func (c *Client) Token(stale string, timeout time.Duration) (string, time.Time, error) {
	resp, err := c.Do(Request{Op: "token", Stale: stale}, timeout)
	if err != nil {
		return "", time.Time{}, err
	}
	if resp.AccessToken == "" {
		return "", time.Time{}, fmt.Errorf("%w: empty token", ErrUnavailable)
	}
	return resp.AccessToken, resp.AccessExpiry, nil
}

// ApplySnapshot sends a CLI write or sync result to the desktop vault.
func (c *Client) ApplySnapshot(snapshot *store.Snapshot, timeout time.Duration) error {
	_, err := c.Do(Request{Op: "apply", Snapshot: snapshot}, timeout)
	return err
}

// Launch opens the GoVault app so it can serve the bridge. It returns
// immediately; the caller waits for the socket.
func Launch() error {
	if err := exec.Command("/usr/bin/open", "-b", "com.ch3n4y.govault").Run(); err != nil {
		// Fall back to the installed application name.
		if err2 := exec.Command("/usr/bin/open", "-a", "GoVault").Run(); err2 != nil {
			return errors.New("desktopbridge: could not open GoVault")
		}
	}
	return nil
}
