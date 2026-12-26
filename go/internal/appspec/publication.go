package appspec

import (
	"crypto/sha256"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

// PublicationPort is the host port of every container endpoint that Caddy
// reaches. Below 1024, no unprivileged process can take it while the
// application is stopped.
const PublicationPort = 1000

// Publication is the loopback address on which one port of one container is
// published for Caddy. It follows from the names alone, so applications can use
// the same port, and an endpoint keeps its address without a list of ports.
// nas-loopback-guard in modules/nas/config/system.nix admits only Caddy and
// root to this range, 127.128.0.0/9.
func Publication(service, container string, port int) string {
	digest := sha256.Sum256(fmt.Appendf(nil, "%s\x00%s\x00%d", service, container, port))
	return net.IPv4(127, 128|digest[0], digest[1], digest[2]).String()
}

// Loopback reports whether a target or a probe names the host itself.
func Loopback(host string) bool {
	return host == "127.0.0.1" || host == "localhost" || host == "::1"
}

// onHost reports whether a connection to host can end at the NAS itself, whose
// public name is publicHost, with or without a port. Unlike Loopback it knows
// the other spellings.
func onHost(host, publicHost string) bool {
	host = strings.TrimSuffix(strings.ToLower(strings.Trim(host, "[]")), ".")
	name, _, _ := strings.Cut(publicHost, ":")
	if host == "" || host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.EqualFold(host, strings.TrimSuffix(name, ".")) {
		return true
	}
	if address, err := netip.ParseAddr(host); err == nil {
		address = address.Unmap().WithZone("")
		return address.IsLoopback() || address.IsUnspecified()
	}
	// Resolvers also read 127.1, 2130706433 and 0x7f.0.0.1 as an address.
	for label := range strings.SplitSeq(host, ".") {
		if _, err := strconv.ParseUint(label, 0, 64); err != nil {
			return false
		}
	}
	return true
}

// publishedReadiness returns the readiness probes of an application with each
// container port replaced by its publication, or nil if no probe names one. A
// port that a listener exposes on the host is probed there.
func publishedReadiness(service object, addresses map[int]string) object {
	if service["readiness"] == nil {
		return nil
	}
	for _, value := range service["listeners"].(object) {
		listener := value.(object)
		exposure := listener["exposure"].(object)
		if listener["protocol"] != "tcp" {
			continue
		}
		for port := range addresses {
			if port == portNumber(exposure["port"]) || (portNumber(exposure["start"]) <= port && port <= portNumber(exposure["end"])) {
				delete(addresses, port)
			}
		}
	}
	redirected := false
	readiness := cloneValue(service["readiness"]).(object)
	for _, value := range items(readiness, "probes") {
		probe := value.(object)
		switch probe["type"] {
		case "tcp":
			if address := addresses[portNumber(probe["port"])]; address != "" && Loopback(probe["host"].(string)) {
				probe["host"], probe["port"], redirected = address, PublicationPort, true
			}
		case "http":
			target, err := url.Parse(probe["url"].(string))
			if err != nil || !Loopback(target.Hostname()) {
				continue
			}
			port, _ := strconv.Atoi(target.Port())
			if target.Port() == "" {
				port = map[string]int{"http": 80, "https": 443}[target.Scheme]
			}
			if address := addresses[port]; address != "" {
				target.Host = net.JoinHostPort(address, strconv.Itoa(PublicationPort))
				probe["url"], redirected = target.String(), true
			}
		}
	}
	if !redirected {
		return nil
	}
	return readiness
}
