package hardening

import (
	"net"
	"sync"
	"time"
)

type limitedListener struct {
	listener net.Listener
	slots    chan struct{}
	admit    func(net.Conn) bool
}

// LimitListener closes connections that fail the optional peer check or exceed the limit.
func LimitListener(listener net.Listener, limit int, admit func(net.Conn) bool) net.Listener {
	return &limitedListener{listener: listener, slots: make(chan struct{}, limit), admit: admit}
}

func (l *limitedListener) Addr() net.Addr { return l.listener.Addr() }
func (l *limitedListener) Close() error   { return l.listener.Close() }

func (l *limitedListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.listener.Accept()
		if err != nil {
			return nil, err
		}
		if l.admit == nil || l.admit(conn) {
			select {
			case l.slots <- struct{}{}:
				return &limitedConn{conn: conn, release: func() { <-l.slots }}, nil
			default:
			}
		}
		_ = conn.Close()
	}
}

type limitedConn struct {
	conn    net.Conn
	release func()
	once    sync.Once
}

func (c *limitedConn) LocalAddr() net.Addr                { return c.conn.LocalAddr() }
func (c *limitedConn) RemoteAddr() net.Addr               { return c.conn.RemoteAddr() }
func (c *limitedConn) Read(p []byte) (int, error)         { return c.conn.Read(p) }
func (c *limitedConn) Write(p []byte) (int, error)        { return c.conn.Write(p) }
func (c *limitedConn) SetDeadline(t time.Time) error      { return c.conn.SetDeadline(t) }
func (c *limitedConn) SetReadDeadline(t time.Time) error  { return c.conn.SetReadDeadline(t) }
func (c *limitedConn) SetWriteDeadline(t time.Time) error { return c.conn.SetWriteDeadline(t) }

func (c *limitedConn) Close() error {
	err := c.conn.Close()
	c.once.Do(c.release)
	return err
}
