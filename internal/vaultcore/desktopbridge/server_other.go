//go:build !darwin

package desktopbridge

import (
	"time"
)

// Handler serves the desktop side of the bridge.
type Handler interface {
	Status() Status
	Session(unlock bool) (*Session, error)
	Lock() error
	Logout() error
}

// ServerOptions configures a bridge server.
type ServerOptions struct {
	VerifyPeer       func(fd int) error
	VerifySignedPeer func(fd int) error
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
func Launch() error                       { return ErrUnavailable }
