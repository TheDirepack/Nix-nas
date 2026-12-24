// +gobra

package cockpitapi

import "net/http"

// PeerCredential is the kernel-reported identity of a connected socket peer.
type PeerCredential struct {
	uid   uint32
	known bool
}

func NewPeerCredential(uid uint32) PeerCredential { return PeerCredential{uid: uid, known: true} }

// PeerPolicy admits root and, when it exists, the Caddy service user.
type PeerPolicy struct {
	caddyUID  uint32
	haveCaddy bool
}

func NewPeerPolicy(caddyUID uint32, haveCaddy bool) PeerPolicy {
	return PeerPolicy{caddyUID, haveCaddy}
}

// Authorized records a peer accepted by PeerPolicy. Its zero value is invalid.
type Authorized struct {
	uid   uint32
	valid bool
}

// Authorize admits a peer allowed by the policy.
//
// @ ensures ok == (c.known && (c.uid == 0 || (p.haveCaddy && c.uid == p.caddyUID)))
// @ ensures res.valid == ok
// @ ensures ok ==> res.uid == c.uid
// @ decreases
func (p PeerPolicy) Authorize(c PeerCredential) (res Authorized, ok bool) {
	if !c.known {
		return Authorized{}, false
	}
	if c.uid == 0 || (p.haveCaddy && c.uid == p.caddyUID) {
		return Authorized{uid: c.uid, valid: true}, true
	}
	return Authorized{}, false
}

const (
	routeJob    = "/setup/api/first-start/job"
	routeReboot = "/setup/api/reboot"
)

// surface is what one socket of the setup API serves.
type surface int

const (
	// forwardAuthSurface takes the requests that Authentik admitted.
	forwardAuthSurface surface = iota
	// capabilitySurface takes requests from anyone; the capability in the
	// request is their only authority. Its connections are counted apart, so
	// they cannot take a slot from the other surface.
	capabilitySurface
)

// serves assigns every request target to exactly one surface.
//
// @ ensures res == ((s == capabilitySurface) == (target == routeJob || target == routeReboot))
// @ decreases
func (s surface) serves(target string) (res bool) {
	return (s == capabilitySurface) == (target == routeJob || target == routeReboot)
}

// JobAuthority proves a valid, unexpired job capability for one job.
type JobAuthority struct{ job JobID }

func (a JobAuthority) Job() JobID { return a.job }

// RebootAuthority is the proof the reboot route requires: either a job
// capability or a completed-plan capability.
type RebootAuthority struct {
	job       JobID
	completed bool
}

func jobReboot(a JobAuthority) RebootAuthority { return RebootAuthority{job: a.job} }

func completedReboot() RebootAuthority { return RebootAuthority{completed: true} }

// verdict is the decision on one request from its head and its peer.
type verdict int

const (
	admitRead verdict = iota
	admitWrite
	// admitJob and admitReboot still need the capability in the request.
	admitJob
	admitReboot
	refusePeer
	refuseRoute
	refuseMethod
	refuseOrigin
)

// admit decides which requests may go on. A request that changes something
// needs a permitted origin, and only the capability surface serves the job and
// reboot routes.
//
// @ requires s == forwardAuthSurface || s == capabilitySurface
// @ preserves forall j int :: { &origins[j] } 0 <= j && j < len(origins) ==> acc(&origins[j], _)
// @ ensures (res == refusePeer) == !peer.valid
// @ ensures (res == admitRead) == (peer.valid && s == forwardAuthSurface && target != routeJob && target != routeReboot && method == http.MethodGet)
// @ ensures (res == admitWrite) == (peer.valid && s == forwardAuthSurface && target != routeJob && target != routeReboot && method == http.MethodPost && OriginSpec(host, seq(origins)))
// @ ensures (res == admitJob) == (peer.valid && s == capabilitySurface && target == routeJob && method == http.MethodGet)
// @ ensures (res == admitReboot) == (peer.valid && s == capabilitySurface && target == routeReboot && method == http.MethodPost && OriginSpec(host, seq(origins)))
// @ decreases
func admit(peer Authorized, s surface, method, target, host string, origins []string) (res verdict) {
	switch {
	case !peer.valid:
		return refusePeer
	case !s.serves(target):
		return refuseRoute
	case s == forwardAuthSurface && method == http.MethodGet:
		return admitRead
	case s == capabilitySurface && target == routeJob && method == http.MethodGet:
		return admitJob
	case method != http.MethodPost || target == routeJob:
		return refuseMethod
	case !originPermitted(host, origins):
		return refuseOrigin
	case s == capabilitySurface:
		return admitReboot
	}
	return admitWrite
}

const (
	capabilityInactivity = 30 * 60 * 1000000000
	capabilityLifetime   = 24 * 60 * 60 * 1000000000
)

// capabilityLive limits a capability to its scope, its lifetime and the time
// since its last use. All times are nanoseconds of the monotonic clock, so a
// time in the future means a damaged record.
//
// @ ensures res == (scope == wanted && 0 <= issued && issued <= used && used <= now && now-issued <= capabilityLifetime && now-used <= capabilityInactivity)
// @ decreases
func capabilityLive(scope, wanted string, now, issued, used int64) (res bool) {
	return scope == wanted && 0 <= issued && issued <= used && used <= now &&
		now-issued <= capabilityLifetime && now-used <= capabilityInactivity
}

/*@
// OriginSpec holds without an Origin header, which means a client that is no
// browser, or for one origin that names the host with HTTPS and the same port.
ghost
decreases
pure func OriginSpec(host string, origins seq[string]) bool {
	return len(origins) == 0 || len(origins) == 1 &&
		(exists end int :: { AuthoritySpec(host, end) } AuthoritySpec(host, end) && sameOriginSpec(origins[0], host, end))
}

// AuthoritySpec holds when the first end bytes of s are a host name or an IPv6
// literal in brackets, and nothing or a decimal port follows.
ghost
decreases
pure func AuthoritySpec(s string, end int) bool {
	return 0 < end && end <= len(s) &&
		(s[0] == '[' ? literalSpec(s, end) : nameSpec(s, end)) &&
		(end == len(s) || s[end] == ':' && end+1 < len(s) && digitsFrom(s, end+1))
}

ghost
requires 0 < end && end <= len(s)
decreases
pure func literalSpec(s string, end int) bool {
	return end >= 3 && s[end-1] == ']' && forall j int :: { s[j] } 1 <= j && j < end-1 ==> literalByte(s[j])
}

ghost
requires 0 < end && end <= len(s)
decreases
pure func nameSpec(s string, end int) bool {
	return forall j int :: { s[j] } 0 <= j && j < end ==> nameByte(s[j])
}

ghost
requires 0 <= from
decreases
pure func digitsFrom(s string, from int) bool {
	return forall j int :: { s[j] } from <= j && j < len(s) ==> '0' <= s[j] && s[j] <= '9'
}

ghost
requires 0 <= from && 0 <= at && 0 <= n && from+n <= len(a) && at+n <= len(b)
decreases
pure func foldSpec(a string, from int, b string, at, n int) bool {
	return forall j int :: { b[j] } at <= j && j < at+n ==> sameFold(a[from+j-at], b[j])
}

ghost
requires 0 <= end && end <= len(host)
decreases
pure func sameOriginSpec(origin, host string, end int) bool {
	return httpsScheme(origin) && 8+end <= len(origin) && foldSpec(origin, 8, host, 0, end) &&
		(defaultPort(host, end) ? defaultPort(origin, 8+end) :
			len(origin) == 8+len(host) && foldSpec(origin, 8+end, host, end, len(host)-end))
}
@*/

// originPermitted compares the Origin header of a browser with the Host header.
// Caddy preserves the public Host on the Unix hop; browser origins omit the
// default HTTPS port even when Host includes it.
//
// @ preserves forall j int :: { &origins[j] } 0 <= j && j < len(origins) ==> acc(&origins[j], _)
// @ ensures res == OriginSpec(host, seq(origins))
// @ decreases
func originPermitted(host string, origins []string) (res bool) {
	if len(origins) == 0 {
		return true
	}
	if len(origins) != 1 {
		return false
	}
	end := authorityEnd(host)
	if end < 0 {
		return false
	}
	return sameOrigin(origins[0], host, end)
}

// authorityEnd returns the length of the host in host[:port], or -1 when s has
// another form.
//
// @ ensures res >= 0 ==> AuthoritySpec(s, res)
// @ ensures forall end int :: { AuthoritySpec(s, end) } AuthoritySpec(s, end) ==> end == res
// @ decreases
func authorityEnd(s string) (res int) {
	if len(s) == 0 {
		return -1
	}
	end := 0
	if s[0] == '[' {
		end = 1
		// @ invariant 1 <= end && end <= len(s)
		// @ invariant forall j int :: { s[j] } 1 <= j && j < end ==> literalByte(s[j])
		// @ decreases len(s) - end
		for end < len(s) && literalByte(s[end]) {
			end++
		}
		if end == 1 || end >= len(s) || s[end] != ']' {
			return -1
		}
		end++
	} else {
		// @ invariant 0 <= end && end <= len(s)
		// @ invariant forall j int :: { s[j] } 0 <= j && j < end ==> nameByte(s[j])
		// @ decreases len(s) - end
		for end < len(s) && nameByte(s[end]) {
			end++
		}
		if end == 0 {
			return -1
		}
	}
	if end == len(s) {
		return end
	}
	if s[end] != ':' || end+1 == len(s) || !digits(s, end+1) {
		return -1
	}
	return end
}

// @ requires 0 <= from
// @ ensures res == digitsFrom(s, from)
// @ decreases
func digits(s string, from int) (res bool) {
	// @ invariant from <= i
	// @ invariant forall j int :: { s[j] } from <= j && j < i && j < len(s) ==> '0' <= s[j] && s[j] <= '9'
	// @ decreases len(s) - i
	for i := from; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// sameOrigin compares an origin with https:// and the authority of host, whose
// name has end bytes.
//
// @ requires 0 <= end && end <= len(host)
// @ ensures res == sameOriginSpec(origin, host, end)
// @ decreases
func sameOrigin(origin, host string, end int) (res bool) {
	if !httpsScheme(origin) || 8+end > len(origin) || !foldEqual(origin, 8, host, 0, end) {
		return false
	}
	if defaultPort(host, end) {
		return defaultPort(origin, 8+end)
	}
	return len(origin) == 8+len(host) && foldEqual(origin, 8+end, host, end, len(host)-end)
}

// foldEqual compares n bytes without regard to ASCII case.
//
// @ requires 0 <= from && 0 <= at && 0 <= n && from+n <= len(a) && at+n <= len(b)
// @ ensures res == foldSpec(a, from, b, at, n)
// @ decreases
func foldEqual(a string, from int, b string, at, n int) (res bool) {
	// @ invariant at <= i && i <= at+n
	// @ invariant forall j int :: { b[j] } at <= j && j < i ==> sameFold(a[from+j-at], b[j])
	// @ decreases at + n - i
	for i := at; i < at+n; i++ {
		if !sameFold(a[from+i-at], b[i]) {
			return false
		}
	}
	return true
}

// @ pure
// @ decreases
func httpsScheme(s string) bool {
	return len(s) >= 8 && sameFold(s[0], 'h') && sameFold(s[1], 't') && sameFold(s[2], 't') && sameFold(s[3], 'p') &&
		sameFold(s[4], 's') && s[5] == ':' && s[6] == '/' && s[7] == '/'
}

// defaultPort reports whether nothing or :443 follows the first end bytes.
//
// @ requires 0 <= end && end <= len(s)
// @ pure
// @ decreases
func defaultPort(s string, end int) bool {
	return len(s) == end || len(s) == end+4 && s[end] == ':' && s[end+1] == '4' && s[end+2] == '4' && s[end+3] == '3'
}

// @ pure
// @ decreases
func sameFold(a, b byte) bool {
	return a == b || 'A' <= a && a <= 'Z' && b == a+32 || 'A' <= b && b <= 'Z' && a == b+32
}

// @ pure
// @ decreases
func nameByte(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '_' || c == '.' || c == '-'
}

// @ pure
// @ decreases
func literalByte(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F' || c == ':' || c == '.'
}

// ValidSurrogateEscapes reports whether every \uD800-\uDFFF escape in valid
// JSON text forms a high/low pair. encoding/json would otherwise replace an
// unpaired escape with U+FFFD and silently turn a password into a different
// credential.
//
// @ preserves forall j int :: { &data[j] } 0 <= j && j < len(data) ==> acc(&data[j], _)
// @ decreases
func ValidSurrogateEscapes(data []byte) bool {
	i := 0
	// @ invariant 0 <= i
	// @ invariant forall j int :: { &data[j] } 0 <= j && j < len(data) ==> acc(&data[j], _)
	// @ decreases len(data) - i
	for i < len(data) {
		if data[i] != '\\' {
			i++
			continue
		}
		if i+1 >= len(data) {
			return false
		}
		if data[i+1] != 'u' {
			i += 2
			continue
		}
		code, ok := hex4(data, i+2)
		if !ok {
			return false
		}
		switch {
		case code >= 0xD800 && code <= 0xDBFF:
			if i+12 > len(data) || data[i+6] != '\\' || data[i+7] != 'u' {
				return false
			}
			lowSurrogate, ok := hex4(data, i+8)
			if !ok || lowSurrogate < 0xDC00 || lowSurrogate > 0xDFFF {
				return false
			}
			i += 12
		case code >= 0xDC00 && code <= 0xDFFF:
			return false
		default:
			i += 6
		}
	}
	return true
}

// @ requires at >= 0
// @ preserves forall j int :: { &data[j] } 0 <= j && j < len(data) ==> acc(&data[j], _)
// @ decreases
func hex4(data []byte, at int) (value int, ok bool) {
	if at+4 > len(data) {
		return 0, false
	}
	// @ invariant 0 <= k && k <= 4
	// @ invariant forall j int :: { &data[j] } 0 <= j && j < len(data) ==> acc(&data[j], _)
	// @ decreases 4 - k
	for k := 0; k < 4; k++ {
		c := data[at+k]
		var digit int
		switch {
		case '0' <= c && c <= '9':
			digit = int(c - '0')
		case 'a' <= c && c <= 'f':
			digit = int(c-'a') + 10
		case 'A' <= c && c <= 'F':
			digit = int(c-'A') + 10
		default:
			return 0, false
		}
		value = value*16 + digit
	}
	return value, true
}
