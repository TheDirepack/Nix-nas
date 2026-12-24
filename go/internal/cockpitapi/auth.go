// +gobra

package cockpitapi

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
// @ ensures ok ==> c.uid == 0 || (p.haveCaddy && c.uid == p.caddyUID)
// @ ensures res.valid == ok
// @ ensures ok ==> c.known && res.uid == c.uid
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

// OriginPermitted reports whether a browser Origin header matches the single
// Host header. Caddy preserves the public Host on the Unix hop; browser
// origins omit the default HTTPS port even when Host includes it. No Origin
// header means a non-browser client.
//
// @ requires forall j int :: { &origins[j] } 0 <= j && j < len(origins) ==> acc(&origins[j], _)
// @ decreases
func OriginPermitted(host string, origins []string) bool {
	if len(origins) == 0 {
		return true
	}
	if len(origins) != 1 {
		return false
	}
	name, port, ok := splitAuthority(lowerASCII(host))
	if !ok {
		return false
	}
	expected := "https://" + name
	origin := lowerASCII(origins[0])
	if port == "" || port == "443" {
		return origin == expected || origin == expected+":443"
	}
	return origin == expected+":"+port
}

// @ decreases
func lowerASCII(s string) string {
	b := []byte(s)
	// @ invariant 0 <= i && i <= len(b)
	// @ invariant forall j int :: { &b[j] } 0 <= j && j < len(b) ==> acc(&b[j])
	// @ decreases len(b) - i
	for i := 0; i < len(b); i++ {
		if 'A' <= b[i] && b[i] <= 'Z' {
			b[i] += 'a' - 'A'
		}
	}
	return string(b)
}

// splitAuthority splits a lowercase host[:port] with a DNS-style name or a
// bracketed IPv6 literal.
//
// @ decreases
func splitAuthority(s string) (name, port string, ok bool) {
	if len(s) == 0 {
		return "", "", false
	}
	end := 0
	if s[0] == '[' {
		end = 1
		// @ invariant 1 <= end && end <= len(s)
		// @ decreases len(s) - end
		for end < len(s) && (isHex(s[end]) || s[end] == ':' || s[end] == '.') {
			end++
		}
		if end == 1 || end >= len(s) || s[end] != ']' {
			return "", "", false
		}
		end++
	} else {
		// @ invariant 0 <= end && end <= len(s)
		// @ decreases len(s) - end
		for end < len(s) && (s[end] >= 'a' && s[end] <= 'z' || s[end] >= '0' && s[end] <= '9' || s[end] == '_' || s[end] == '.' || s[end] == '-') {
			end++
		}
		if end == 0 {
			return "", "", false
		}
	}
	name = s[:end]
	if end == len(s) {
		return name, "", true
	}
	if s[end] != ':' || end+1 == len(s) {
		return "", "", false
	}
	port = s[end+1:]
	// @ invariant 0 <= i && i <= len(port)
	// @ decreases len(port) - i
	for i := 0; i < len(port); i++ {
		if port[i] < '0' || port[i] > '9' {
			return "", "", false
		}
	}
	return name, port, true
}

// @ pure
// @ decreases
func isHex(c byte) bool { return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' }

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
