// +gobra

package unlockapi

import (
	"net"
	"sync"
	"syscall"
	"time"
)

// MaxConnections bounds the open connections of one listener.
const MaxConnections = 8

// connectionCount limits concurrent connections.
type connectionCount struct {
	mu sync.Mutex
	n  int
}

/*@
pred countInv(c *connectionCount) { acc(&c.n) && 0 <= c.n && c.n <= MaxConnections }

pred (c *connectionCount) Ready() {
	acc(c.mu.LockP(), _) && c.mu.LockInv() == countInv{c}
}
@*/

// @ ensures res != nil && res.Ready()
func newConnectionCount() (res *connectionCount) {
	res = &connectionCount{}
	// @ fold countInv{res}()
	// @ res.mu.SetInv(countInv{res})
	// @ fold res.Ready()
	return res
}

// enter claims a place unless MaxConnections are in use.
//
// @ requires acc(c.Ready(), _)
// @ ensures ok == (taken < MaxConnections)
func (c *connectionCount) enter() (ok bool /*@, ghost taken int @*/) {
	// @ unfold acc(c.Ready(), _)
	c.mu.Lock()
	defer c.mu.Unlock()
	// @ unfold countInv{c}()
	// @ taken = c.n
	ok = c.n < MaxConnections
	if ok {
		c.n++
	}
	// @ fold countInv{c}()
	return ok /*@, taken @*/
}

// @ requires acc(c.Ready(), _)
func (c *connectionCount) leave() {
	// @ unfold acc(c.Ready(), _)
	c.mu.Lock()
	defer c.mu.Unlock()
	// @ unfold countInv{c}()
	if c.n > 0 {
		c.n--
	}
	// @ fold countInv{c}()
}

// PeerListener admits only Unix-socket peers whose SO_PEERCRED uid is
// allowed, and at most MaxConnections at once; others are closed unread.
type PeerListener struct {
	Listener net.Listener
	Allowed  map[uint32]bool
	open     *connectionCount
}

/*@
pred (l *PeerListener) Mem() {
	acc(l) && l.Listener != nil && l.Listener.Mem() && acc(l.Allowed, _) && l.open != nil && acc(l.open.Ready(), _)
}

(*PeerListener) implements net.Listener {
	(l *PeerListener) Accept() (c net.Conn, err error) {
		c, err = l.Accept()
	}

	(l *PeerListener) Close() (err error) {
		unfold l.Mem()
		err = l.Close()
		fold l.Mem()
	}

	(l *PeerListener) Addr() (a net.Addr) {
		unfold acc(l.Mem(), 1/1000)
		a = l.Addr()
		fold acc(l.Mem(), 1/1000)
	}
}
@*/

// Close closes the wrapped listener.
// @ requires l.Listener != nil && l.Listener.Mem()
// @ ensures l.Listener.Mem()
func (l PeerListener) Close() error { return l.Listener.Close() }

// Addr returns the wrapped listener's address.
// @ requires l.Listener != nil && acc(l.Listener.Mem(), 1/1000)
// @ ensures acc(l.Listener.Mem(), 1/1000)
func (l PeerListener) Addr() net.Addr { return l.Listener.Addr() }

// NewPeerListener wraps a Unix listener.
// @ requires l != nil && l.Mem() && acc(allowed, _)
// @ ensures res.Mem()
func NewPeerListener(l net.Listener, allowed map[uint32]bool) (res *PeerListener) {
	res = &PeerListener{Listener: l, Allowed: allowed, open: newConnectionCount()}
	// @ fold res.Mem()
	return res
}

// @ trusted
// @ ensures ok ==> c != nil
// @ decreases _
func peerUID(c net.Conn) (uid uint32, ok bool) {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return 0, false
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return 0, false
	}
	var cred *syscall.Ucred
	var serr error
	if err := raw.Control(func(fd uintptr) {
		cred, serr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED) // #nosec -- fd fits int
	}); err != nil || serr != nil {
		return 0, false
	}
	return cred.Uid, true
}

type gatedConn struct {
	Conn net.Conn
	open *connectionCount
	// mu guards closed: net/http may close a connection more than once.
	mu     sync.Mutex
	closed bool
}

/*@
pred closedInv(g *gatedConn) { acc(&g.closed) }

pred (g *gatedConn) Mem() {
	acc(&g.Conn) && g.Conn != nil && g.Conn.Mem() && acc(&g.open, _) && g.open != nil && acc(g.open.Ready(), _) &&
	acc(g.mu.LockP(), _) && g.mu.LockInv() == closedInv{g}
}
@*/

// @ requires g.Mem()
// @ requires forall i int :: 0 <= i && i < len(b) ==> acc(&b[i])
// @ ensures g.Mem()
// @ ensures forall i int :: 0 <= i && i < len(b) ==> acc(&b[i])
func (g *gatedConn) Read(b []byte) (n int, err error) {
	// @ unfold g.Mem()
	n, err = g.Conn.Read(b)
	// @ fold g.Mem()
	return n, err
}

// @ requires g.Mem()
// @ requires forall i int :: 0 <= i && i < len(b) ==> acc(&b[i], 1/1000)
// @ ensures g.Mem()
// @ ensures forall i int :: 0 <= i && i < len(b) ==> acc(&b[i], 1/1000)
func (g *gatedConn) Write(b []byte) (n int, err error) {
	// @ unfold g.Mem()
	n, err = g.Conn.Write(b)
	// @ fold g.Mem()
	return n, err
}

// @ requires acc(g.Mem(), 1/1000)
// @ ensures acc(g.Mem(), 1/1000)
func (g *gatedConn) LocalAddr() (a net.Addr) {
	// @ unfold acc(g.Mem(), 1/1000)
	a = g.Conn.LocalAddr()
	// @ fold acc(g.Mem(), 1/1000)
	return a
}

// @ requires acc(g.Mem(), 1/1000)
// @ ensures acc(g.Mem(), 1/1000)
func (g *gatedConn) RemoteAddr() (a net.Addr) {
	// @ unfold acc(g.Mem(), 1/1000)
	a = g.Conn.RemoteAddr()
	// @ fold acc(g.Mem(), 1/1000)
	return a
}

// @ requires g.Mem()
// @ ensures g.Mem()
func (g *gatedConn) SetDeadline(t time.Time) (err error) {
	// @ unfold g.Mem()
	err = g.Conn.SetDeadline(t)
	// @ fold g.Mem()
	return err
}

// @ requires g.Mem()
// @ ensures g.Mem()
func (g *gatedConn) SetReadDeadline(t time.Time) (err error) {
	// @ unfold g.Mem()
	err = g.Conn.SetReadDeadline(t)
	// @ fold g.Mem()
	return err
}

// @ requires g.Mem()
// @ ensures g.Mem()
func (g *gatedConn) SetWriteDeadline(t time.Time) (err error) {
	// @ unfold g.Mem()
	err = g.Conn.SetWriteDeadline(t)
	// @ fold g.Mem()
	return err
}

// Close frees the connection's place on the first call only.
//
// @ requires g.Mem()
func (g *gatedConn) Close() error {
	// @ unfold g.Mem()
	if g.firstClose() {
		g.open.leave()
	}
	return g.Conn.Close()
}

// @ requires acc(g.mu.LockP(), _) && g.mu.LockInv() == closedInv{g}
func (g *gatedConn) firstClose() (first bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	// @ unfold closedInv{g}()
	first = !g.closed
	g.closed = true
	// @ fold closedInv{g}()
	return first
}

// Accept returns the next admitted connection.
// @ requires l.Mem()
// @ ensures l.Mem()
// @ ensures err == nil ==> res != nil && res.Mem()
func (l *PeerListener) Accept() (res net.Conn, err error) {
	// @ unfold l.Mem()
	// @ invariant acc(l) && l.Listener != nil && l.Listener.Mem() && acc(l.Allowed, _) && l.open != nil && acc(l.open.Ready(), _)
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			// @ fold l.Mem()
			return nil, err
		}
		uid, ok := peerUID(c)
		if !ok || !l.Allowed[uid] {
			_ = c.Close()
			continue
		}
		// @ assert uid elem domain(l.Allowed) && l.Allowed[uid]
		g, ok := admit(l.open, c)
		if !ok {
			_ = c.Close()
			continue
		}
		// @ fold l.Mem()
		return g, nil
	}
}

// @ requires open != nil && acc(open.Ready(), _)
// @ requires c != nil && c.Mem()
// @ ensures ok ==> res != nil && res.Mem()
// @ ensures !ok ==> c.Mem()
func admit(open *connectionCount, c net.Conn) (res net.Conn, ok bool) {
	entered /*@, taken @*/ := open.enter()
	if !entered {
		return nil, false
	}
	g := &gatedConn{Conn: c, open: open}
	// @ fold closedInv{g}()
	// @ g.mu.SetInv(closedInv{g})
	// @ fold g.Mem()
	return g, true
}
