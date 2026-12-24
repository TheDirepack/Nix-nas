package cockpitapi

import (
	"context"
	"errors"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

// The setup API listens on permissioned Unix sockets only: no TCP listener
// exists, and only root and the Caddy service user may connect.

// capabilitySocketName is the second socket, beside the configured one.
const capabilitySocketName = "capability.sock"

func (a *App) caddyUID() (uint32, bool) {
	account, err := user.Lookup(a.Cfg.CaddyUser)
	if err != nil {
		return 0, false
	}
	uid, err := strconv.ParseUint(account.Uid, 10, 32)
	return uint32(uid), err == nil
}

func (a *App) defaultPolicy() PeerPolicy {
	uid, ok := a.caddyUID()
	return NewPeerPolicy(uid, ok)
}

func peerCredential(conn net.Conn) PeerCredential {
	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		return PeerCredential{}
	}
	raw, err := unixConn.SyscallConn()
	if err != nil {
		return PeerCredential{}
	}
	var credentials *unix.Ucred
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		credentials, sockErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil || sockErr != nil || credentials == nil {
		return PeerCredential{}
	}
	return NewPeerCredential(credentials.Uid)
}

// gatedListener drops unauthorized peers without a response, bounds the
// number of live connections, and gives every connection one wall-clock
// deadline for reading its request. A trickling client cannot extend it.
type gatedListener struct {
	Listener net.Listener
	app      *App
	gate     chan struct{}
}

func (l *gatedListener) Close() error { return l.Listener.Close() }

func (l *gatedListener) Addr() net.Addr { return l.Listener.Addr() }

type gatedConn struct {
	Conn    net.Conn
	auth    Authorized
	release func()
	once    sync.Once
}

func (c *gatedConn) Close() error {
	c.once.Do(c.release)
	return c.Conn.Close()
}

func (c *gatedConn) Read(b []byte) (int, error) { return c.Conn.Read(b) }

func (c *gatedConn) Write(b []byte) (int, error) { return c.Conn.Write(b) }

func (c *gatedConn) LocalAddr() net.Addr { return c.Conn.LocalAddr() }

func (c *gatedConn) RemoteAddr() net.Addr { return c.Conn.RemoteAddr() }

func (c *gatedConn) SetDeadline(t time.Time) error { return c.Conn.SetDeadline(t) }

func (c *gatedConn) SetReadDeadline(t time.Time) error { return c.Conn.SetReadDeadline(t) }

func (c *gatedConn) SetWriteDeadline(t time.Time) error { return c.Conn.SetWriteDeadline(t) }

func (l *gatedListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		auth, allowed := l.app.Policy().Authorize(peerCredential(conn))
		if !allowed {
			l.app.diagnostic("nas-setup-api rejected a connection from an unauthorized peer")
			_ = conn.Close()
			continue
		}
		select {
		case l.gate <- struct{}{}:
		default:
			l.app.diagnostic("nas-setup-api at connection limit; rejecting connection")
			_ = conn.Close()
			continue
		}
		_ = conn.SetReadDeadline(time.Now().Add(l.app.Cfg.SocketTimeout))
		return &gatedConn{Conn: conn, auth: auth, release: func() { <-l.gate }}, nil
	}
}

// Server is the bound setup API.
type Server struct {
	surfaces []surfaceServer
}

type surfaceServer struct {
	http   *http.Server
	listen net.Listener
}

type diagnosticWriter struct{ app *App }

func (w diagnosticWriter) Write(p []byte) (int, error) {
	w.app.diagnostic("nas-setup-api server: " + strings.TrimSpace(string(p)))
	return len(p), nil
}

func (a *App) permissionSetupSocket(path string) error {
	dir := filepath.Dir(path)
	group, err := user.LookupGroup(a.Cfg.CaddyGroup)
	if err != nil {
		// #nosec G302 -- socket parent directory is owner-only without the service group.
		if err := os.Chmod(dir, 0o700); err != nil {
			return err
		}
		// #nosec G302 -- this is a Unix socket node, with owner-only access.
		return os.Chmod(path, 0o700)
	}
	gid, err := strconv.Atoi(group.Gid)
	if err != nil {
		return err
	}
	// Production runs as root and takes ownership; elsewhere (tests) the
	// group and other bits apply without changing ownership.
	_ = os.Chown(dir, 0, gid)
	// #nosec G302 -- the socket parent directory permits traversal by the configured proxy group.
	if err := os.Chmod(dir, 0o750); err != nil {
		return err
	}
	_ = os.Chown(path, 0, gid)
	// #nosec G302 -- the proxy's dedicated group must be able to connect to the socket.
	return os.Chmod(path, 0o770)
}

// NewServer binds the setup socket and the capability socket beside it.
func (a *App) NewServer(path string) (*Server, error) {
	server := &Server{}
	for _, socket := range []struct {
		surface surface
		path    string
	}{
		{forwardAuthSurface, path},
		{capabilitySurface, filepath.Join(filepath.Dir(path), capabilitySocketName)},
	} {
		bound, err := a.bindSurface(socket.surface, socket.path)
		if err != nil {
			for _, other := range server.surfaces {
				_ = other.listen.Close()
			}
			return nil, err
		}
		server.surfaces = append(server.surfaces, bound)
	}
	return server, nil
}

func (a *App) bindSurface(served surface, path string) (surfaceServer, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return surfaceServer{}, err
	}
	if info, err := os.Lstat(path); err == nil && info.Mode().Type() == os.ModeSocket {
		_ = os.Remove(path)
	}
	// Bind under a restrictive umask so the node is never briefly world-accessible.
	previous := unix.Umask(0o177)
	listener, err := net.Listen("unix", path)
	unix.Umask(previous)
	if err != nil {
		return surfaceServer{}, err
	}
	if err := a.permissionSetupSocket(path); err != nil {
		_ = listener.Close()
		return surfaceServer{}, err
	}
	limit := a.Cfg.MaxConnections
	if limit < 1 {
		limit = 8
	}
	gate := make(chan struct{}, limit)
	server := &http.Server{
		Handler: &setupHandler{app: a, surface: served},
		ConnContext: func(ctx context.Context, conn net.Conn) context.Context {
			if c, ok := conn.(*gatedConn); ok {
				return context.WithValue(ctx, authorizedKey{}, c.auth)
			}
			return ctx
		},
		MaxHeaderBytes: 64 << 10,
		// One wall-clock deadline for the whole request; handlers clear it once
		// the body is read so slow commands can still answer.
		ReadTimeout: a.Cfg.SocketTimeout,
		ErrorLog:    log.New(diagnosticWriter{a}, "", 0),
	}
	server.SetKeepAlivesEnabled(false)
	return surfaceServer{server, &gatedListener{Listener: listener, app: a, gate: gate}}, nil
}

// Serve blocks until Close. When one surface fails, the other one stops too.
func (s *Server) Serve() error {
	results := make(chan error, len(s.surfaces))
	for _, bound := range s.surfaces {
		go func() { results <- bound.http.Serve(bound.listen) }()
	}
	var failure error
	for range s.surfaces {
		if err := <-results; !errors.Is(err, http.ErrServerClosed) {
			failure = errors.Join(failure, err, s.Close())
		}
	}
	return failure
}

// Close also closes a listener that is not served yet.
func (s *Server) Close() error {
	var failure error
	for _, bound := range s.surfaces {
		failure = errors.Join(failure, bound.http.Close())
		_ = bound.listen.Close()
	}
	return failure
}

// Serve runs the setup API on an absolute socket path until interrupted.
func (a *App) Serve(path string) error {
	socket, err := syspath.NewAbs(path)
	if err != nil {
		return errors.New("serve requires an absolute socket path")
	}
	path = socket.String()
	server, err := a.NewServer(path)
	if err != nil {
		return err
	}
	a.info("nas-setup-api listening on unix:" + path)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go func() { <-ctx.Done(); _ = server.Close() }()
	return server.Serve()
}
