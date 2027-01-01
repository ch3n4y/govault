//go:build darwin

package desktopbridge

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Handler serves the desktop side of the bridge.
type Handler interface {
	Status() Status
	// Session returns the unlocked session. When unlock is true and the
	// vault is locked or signed out, the app asks the user to unlock or
	// sign in and waits until it is unlocked.
	Session(unlock bool) (*Session, error)
	Lock() error
	Logout() error
}

// ServerOptions configures a bridge server. Tests replace VerifyPeer.
type ServerOptions struct {
	// VerifyPeer checks the connecting process for non-secret requests.
	VerifyPeer func(fd int) error
	// VerifySignedPeer checks the connecting process before a session or
	// control request. It must verify the signature as well as the uid.
	VerifySignedPeer func(fd int) error
}

// Server is the app's CLI bridge listener.
type Server struct {
	path    string
	ln      net.Listener
	handler Handler
	opts    ServerOptions
	done    chan struct{}
	once    sync.Once
}

// StartServer listens at path, removing a stale socket left by a crashed
// app. Another live listener at path is an error.
func StartServer(path string, handler Handler, opts ServerOptions) (*Server, error) {
	if opts.VerifyPeer == nil {
		opts.VerifyPeer = SameUserPeer
	}
	if opts.VerifySignedPeer == nil {
		opts.VerifySignedPeer = VerifyClientPeer
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	if conn, err := net.DialTimeout("unix", path, 150*time.Millisecond); err == nil {
		conn.Close()
		return nil, fmt.Errorf("desktopbridge: %s is already served", path)
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		ln.Close()
		os.Remove(path)
		return nil, err
	}
	s := &Server{path: path, ln: ln, handler: handler, opts: opts, done: make(chan struct{})}
	go s.serve()
	return s, nil
}

// Close stops the listener and removes the socket.
func (s *Server) Close() error {
	if s == nil {
		return nil
	}
	var err error
	s.once.Do(func() {
		close(s.done)
		err = s.ln.Close()
		_ = os.Remove(s.path)
	})
	return err
}

func (s *Server) serve() {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			select {
			case <-s.done:
				return
			default:
				continue
			}
		}
		go s.handle(conn)
	}
}

func (s *Server) handle(conn net.Conn) {
	defer conn.Close()
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return
	}
	var peerErr error
	if err := raw.Control(func(fd uintptr) { peerErr = s.opts.VerifyPeer(int(fd)) }); err != nil || peerErr != nil {
		_ = json.NewEncoder(conn).Encode(Response{Version: ProtocolVersion, Error: ErrCodeDenied})
		return
	}
	var req Request
	if err := json.NewDecoder(conn).Decode(&req); err != nil {
		_ = json.NewEncoder(conn).Encode(Response{Version: ProtocolVersion, Error: ErrCodeBad})
		return
	}
	if req.Version != ProtocolVersion {
		_ = json.NewEncoder(conn).Encode(Response{Version: ProtocolVersion, Error: ErrCodeVersion})
		return
	}
	if req.Op == "session" || req.Op == "lock" || req.Op == "logout" {
		if err := raw.Control(func(fd uintptr) { peerErr = s.opts.VerifySignedPeer(int(fd)) }); err != nil || peerErr != nil {
			_ = json.NewEncoder(conn).Encode(Response{Version: ProtocolVersion, Error: ErrCodeDenied})
			return
		}
	}
	_ = json.NewEncoder(conn).Encode(s.answer(req))
}

func (s *Server) answer(req Request) Response {
	resp := Response{Version: ProtocolVersion, Status: s.handler.Status()}
	if !resp.Status.Enabled && req.Op != "status" {
		resp.Error = ErrCodeDisabled
		return resp
	}
	switch req.Op {
	case "status":
		resp.OK = true
	case "session":
		sess, err := s.handler.Session(req.Unlock)
		resp.Status = s.handler.Status()
		switch {
		case err == nil:
			resp.OK = true
			resp.Session = sess
		case errors.Is(err, ErrLocked):
			resp.Error = ErrCodeLocked
		case errors.Is(err, ErrLoggedOut):
			resp.Error = ErrCodeLoggedOut
		case errors.Is(err, ErrDisabled):
			resp.Error = ErrCodeDisabled
		case errors.Is(err, ErrUnavailable):
			resp.Error = ErrCodeTimeout
		default:
			resp.Error = ErrCodeInternal
		}
	case "lock":
		if err := s.handler.Lock(); err != nil {
			resp.Error = ErrCodeInternal
		} else {
			resp.OK = true
		}
		resp.Status = s.handler.Status()
	case "logout":
		if err := s.handler.Logout(); err != nil {
			resp.Error = ErrCodeInternal
		} else {
			resp.OK = true
		}
		resp.Status = s.handler.Status()
	default:
		resp.Error = ErrCodeBad
	}
	return resp
}
