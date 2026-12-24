// +gobra

// Package peercred reads which user is at the other end of a Unix socket.
package peercred

import (
	"net"
	"syscall"
)

// UID returns the user that connected, as the kernel recorded it at connect. Of
// any other kind of connection it knows nothing.
//
// @ trusted
// @ decreases _
func UID(c net.Conn) (uid uint32, ok bool) {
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
