package preset

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"syscall"
	"time"
)

// internalNetworks are the networks that netip has no name for and that lead
// to no server on the internet, or lead to another address inside this one.
var internalNetworks = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"), // carriers, Tailscale and NetBird
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("::/96"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("fec0::/10"),
}

func public(address netip.Addr) bool {
	address = address.Unmap().WithZone("")
	if !address.IsGlobalUnicast() || address.IsPrivate() {
		return false
	}
	for _, network := range internalNetworks {
		if network.Contains(address) {
			return false
		}
	}
	return true
}

// refuseInternal runs after the name is resolved and before the connection, so
// neither a redirect nor a name that changes its address gets past it.
func refuseInternal(_, address string, _ syscall.RawConn) error {
	target, err := netip.ParseAddrPort(address)
	if err != nil {
		return err
	}
	if !public(target.Addr()) {
		return fmt.Errorf("the link leads to %s, which is not on the internet", target.Addr())
	}
	return nil
}

// publicTransport connects to servers on the internet, and to the one that the
// configuration of the NAS names as the catalogue, wherever that is.
func publicTransport(catalogue string) *http.Transport {
	open := &net.Dialer{Timeout: 10 * time.Second}
	guarded := &net.Dialer{Timeout: 10 * time.Second, Control: refuseInternal}
	trusted := ""
	if address, err := url.Parse(catalogue); err == nil && address.Hostname() != "" {
		port := address.Port()
		if port == "" {
			port = "443"
		}
		trusted = net.JoinHostPort(address.Hostname(), port)
	}
	return &http.Transport{
		// A proxy would resolve the name itself, out of reach of the guard.
		Proxy:               nil,
		ForceAttemptHTTP2:   true,
		TLSHandshakeTimeout: 10 * time.Second,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			if address == trusted {
				return open.DialContext(ctx, network, address)
			}
			return guarded.DialContext(ctx, network, address)
		},
	}
}
