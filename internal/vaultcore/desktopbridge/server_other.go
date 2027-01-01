//go:build !darwin

package desktopbridge

import (
	"time"

	"github.com/ch3n4y/govault/internal/vaultcore/store"
)

// Handler serves the desktop side of the bridge.
type Handler interface {
	Status() Status
	Session(unlock bool) (*Session, error)
	Token(stale string) (string, time.Time, error)
	ApplySnapshot(snapshot *store.Snapshot) error
	Lock() error
	Logout() error
}

// ServerOptions configures a bridge server.
type ServerOptions struct {
	VerifyPeer       func(fd int) error
	VerifySignedPeer func(fd int) error
	ReadTimeout      time.Duration
	WriteTimeout     time.Duration
	MaxRequestBytes  int64
	MaxConnections   int
}

// Server is unavailable outside macOS; gv keeps its own login there.
type Server struct{}

func StartServer(string, Handler, ServerOptions) (*Server, error) { return nil, ErrUnavailable }
func (s *Server) Close() error                                    { return nil }

// Client is unavailable outside macOS.
type Client struct {
	Path         string
	VerifyServer func(fd int) error
	DialTimeout  time.Duration
}

func (c *Client) Do(Request, time.Duration) (Response, error) {
	return Response{}, ErrUnavailable
}
func (c *Client) Status() (Status, error) { return Status{}, ErrUnavailable }
func (c *Client) Token(string, time.Duration) (string, time.Time, error) {
	return "", time.Time{}, ErrUnavailable
}
func (c *Client) ApplySnapshot(*store.Snapshot, time.Duration) error { return ErrUnavailable }
func Launch() error                                                  { return ErrUnavailable }
