//go:build darwin

package desktopbridge

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/ch3n4y/govault/internal/vaultcore/store"
)

// Handler serves the desktop side of the bridge.
type Handler interface {
	Status() Status
	// Session returns the unlocked session. When unlock is true and the
	// vault is locked or signed out, the app asks the user to unlock or
	// sign in and waits until it is unlocked.
	Session(unlock bool) (*Session, error)
	// Token returns a currently valid access token other than stale, letting
	// the desktop app manage renewal of its own refresh token.
	Token(stale string) (string, time.Time, error)
	// ApplySnapshot installs a snapshot committed by gv in the shared
	// profile, unless the desktop already has a newer one.
	ApplySnapshot(snapshot *store.Snapshot) error
	Lock() error
	Logout() error
}

const (
	defaultReadTimeout   = 10 * time.Second
	defaultWriteTimeout  = 30 * time.Second
	defaultMaxRequest    = 64 << 10
	defaultMaxConnection = 64
	closeWait            = 5 * time.Second
)

// ServerOptions configures a bridge server. Tests replace VerifyPeer and
// VerifySignedPeer; zero limits use the defaults.
type ServerOptions struct {
	// VerifyPeer checks the connecting process for non-secret requests.
	VerifyPeer func(fd int) error
	// VerifySignedPeer checks the connecting process before a session or
	// control request. It must verify the signature as well as the uid.
	VerifySignedPeer func(fd int) error
	ReadTimeout      time.Duration
	WriteTimeout     time.Duration
	MaxRequestBytes  int64
	MaxConnections   int
}

// Server is the app's CLI bridge listener.
type Server struct {
	path      string
	ln        net.Listener
	handler   Handler
	opts      ServerOptions
	boundPeer bool
	sockInfo  os.FileInfo

	done chan struct{}
	once sync.Once

	mu    sync.Mutex
	conns map[net.Conn]struct{}
	wg    sync.WaitGroup
	sem   chan struct{}
}

// StartServer listens at path, removing a stale socket left by a crashed
// app. Another live listener at path is an error. The directory and socket
// must be private to the current user.
func StartServer(path string, handler Handler, opts ServerOptions) (*Server, error) {
	boundPeer := opts.VerifyPeer == nil && opts.VerifySignedPeer == nil
	if opts.VerifyPeer == nil {
		opts.VerifyPeer = SameUserPeer
	}
	if opts.VerifySignedPeer == nil {
		opts.VerifySignedPeer = VerifyClientPeer
	}
	if opts.ReadTimeout <= 0 {
		opts.ReadTimeout = defaultReadTimeout
	}
	if opts.WriteTimeout <= 0 {
		opts.WriteTimeout = defaultWriteTimeout
	}
	if opts.MaxRequestBytes <= 0 {
		opts.MaxRequestBytes = defaultMaxRequest
	}
	if opts.MaxConnections <= 0 {
		opts.MaxConnections = defaultMaxConnection
	}
	dir := filepath.Dir(path)
	if err := ensurePrivateDir(dir); err != nil {
		return nil, err
	}
	if fi, err := os.Lstat(path); err == nil {
		if err := checkPrivateSocket(path); err != nil {
			return nil, err
		}
		if conn, err := net.DialTimeout("unix", path, 150*time.Millisecond); err == nil {
			conn.Close()
			return nil, fmt.Errorf("desktopbridge: %s is already served", path)
		}
		if now, err := os.Lstat(path); err != nil || !os.SameFile(fi, now) {
			return nil, fmt.Errorf("desktopbridge: %s changed while starting", path)
		}
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		ln.Close()
		_ = os.Remove(path)
		return nil, err
	}
	if err := checkPrivateSocket(path); err != nil {
		ln.Close()
		_ = os.Remove(path)
		return nil, err
	}
	sockInfo, err := os.Lstat(path)
	if err != nil {
		ln.Close()
		_ = os.Remove(path)
		return nil, err
	}
	s := &Server{
		path: path, ln: ln, handler: handler, opts: opts, boundPeer: boundPeer,
		sockInfo: sockInfo, done: make(chan struct{}),
		conns: make(map[net.Conn]struct{}), sem: make(chan struct{}, opts.MaxConnections),
	}
	go s.serve()
	return s, nil
}

// Close stops the listener, closes active connections and removes our socket.
func (s *Server) Close() error {
	if s == nil {
		return nil
	}
	var err error
	s.once.Do(func() {
		close(s.done)
		err = s.ln.Close()
		s.mu.Lock()
		conns := make([]net.Conn, 0, len(s.conns))
		for c := range s.conns {
			conns = append(conns, c)
		}
		s.mu.Unlock()
		for _, c := range conns {
			_ = c.Close()
		}
		if now, lerr := os.Lstat(s.path); lerr == nil && s.sockInfo != nil && os.SameFile(s.sockInfo, now) {
			_ = os.Remove(s.path)
		}
		finished := make(chan struct{})
		go func() { s.wg.Wait(); close(finished) }()
		select {
		case <-finished:
		case <-time.After(closeWait):
		}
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
		select {
		case s.sem <- struct{}{}:
		default:
			_ = conn.Close()
			continue
		}
		s.mu.Lock()
		select {
		case <-s.done:
			s.mu.Unlock()
			<-s.sem
			_ = conn.Close()
			return
		default:
		}
		s.conns[conn] = struct{}{}
		s.wg.Add(1)
		s.mu.Unlock()
		go s.handle(conn)
	}
}

func (s *Server) handle(conn net.Conn) {
	defer func() {
		s.mu.Lock()
		delete(s.conns, conn)
		s.mu.Unlock()
		<-s.sem
		_ = conn.Close()
		s.wg.Done()
	}()
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return
	}
	var peer *boundPeer
	var peerErr error
	if s.boundPeer {
		if err := raw.Control(func(fd uintptr) {
			peer, peerErr = newBoundPeer(int(fd))
			if peerErr == nil {
				peerErr = peer.verifySameUser()
			}
		}); err != nil || peerErr != nil {
			if peer != nil {
				peer.close()
			}
			_ = s.respond(conn, Response{Version: ProtocolVersion, Error: ErrCodeDenied})
			return
		}
		defer peer.close()
	} else {
		if err := raw.Control(func(fd uintptr) { peerErr = s.opts.VerifyPeer(int(fd)) }); err != nil || peerErr != nil {
			_ = s.respond(conn, Response{Version: ProtocolVersion, Error: ErrCodeDenied})
			return
		}
	}
	_ = conn.SetReadDeadline(time.Now().Add(s.opts.ReadTimeout))
	limited := &io.LimitedReader{R: conn, N: s.opts.MaxRequestBytes + 1}
	var req Request
	if err := json.NewDecoder(limited).Decode(&req); err != nil {
		_ = s.respond(conn, Response{Version: ProtocolVersion, Error: ErrCodeBad})
		return
	}
	if limited.N <= 0 {
		_ = s.respond(conn, Response{Version: ProtocolVersion, Error: ErrCodeBad})
		return
	}
	if req.Version != ProtocolVersion {
		_ = s.respond(conn, Response{Version: ProtocolVersion, Error: ErrCodeVersion})
		return
	}
	if req.Op == "session" || req.Op == "lock" || req.Op == "logout" || req.Op == "token" || req.Op == "apply" {
		if s.boundPeer {
			peerErr = peer.verifySigned("com.ch3n4y.govault.gv")
		} else if err := raw.Control(func(fd uintptr) { peerErr = s.opts.VerifySignedPeer(int(fd)) }); err != nil {
			peerErr = err
		}
		if peerErr != nil {
			_ = s.respond(conn, Response{Version: ProtocolVersion, Error: ErrCodeDenied})
			return
		}
	}
	_ = s.respond(conn, s.answer(req))
}

func (s *Server) respond(conn net.Conn, resp Response) error {
	_ = conn.SetWriteDeadline(time.Now().Add(s.opts.WriteTimeout))
	return json.NewEncoder(conn).Encode(resp)
}

func mapHandlerError(err error) string {
	switch {
	case errors.Is(err, ErrLocked):
		return ErrCodeLocked
	case errors.Is(err, ErrLoggedOut):
		return ErrCodeLoggedOut
	case errors.Is(err, ErrDisabled):
		return ErrCodeDisabled
	case errors.Is(err, ErrDenied):
		return ErrCodeDenied
	case errors.Is(err, ErrUnavailable):
		return ErrCodeTimeout
	default:
		return ErrCodeInternal
	}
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
		if err == nil {
			resp.OK = true
			resp.Session = sess
		} else {
			resp.Error = mapHandlerError(err)
		}
	case "token":
		tok, expiry, err := s.handler.Token(req.Stale)
		resp.Status = s.handler.Status()
		if err == nil {
			resp.OK = true
			resp.AccessToken, resp.AccessExpiry = tok, expiry
		} else {
			resp.Error = mapHandlerError(err)
		}
	case "apply":
		if req.Snapshot == nil {
			resp.Error = ErrCodeBad
			return resp
		}
		if err := s.handler.ApplySnapshot(req.Snapshot); err != nil {
			resp.Error = mapHandlerError(err)
		} else {
			resp.OK = true
		}
		resp.Status = s.handler.Status()
	case "lock":
		if err := s.handler.Lock(); err != nil {
			resp.Error = mapHandlerError(err)
		} else {
			resp.OK = true
		}
		resp.Status = s.handler.Status()
	case "logout":
		if err := s.handler.Logout(); err != nil {
			resp.Error = mapHandlerError(err)
		} else {
			resp.OK = true
		}
		resp.Status = s.handler.Status()
	default:
		resp.Error = ErrCodeBad
	}
	return resp
}
