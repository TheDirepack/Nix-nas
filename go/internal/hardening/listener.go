package hardening

import (
	"errors"
	"net"
	"os"
	"strconv"
)

// InheritedListener takes the one socket that systemd opened for this process.
// There is no fallback to a listener of its own, which could have other
// permissions.
func InheritedListener() (net.Listener, error) {
	if os.Getenv("LISTEN_PID") != strconv.Itoa(os.Getpid()) || os.Getenv("LISTEN_FDS") != "1" {
		return nil, errors.New("systemd passed no listener")
	}
	return listenerOf(3)
}

func listenerOf(descriptor uintptr) (net.Listener, error) {
	file := os.NewFile(descriptor, "systemd.socket")
	defer file.Close()
	return net.FileListener(file)
}
