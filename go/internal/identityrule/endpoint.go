package identityrule

import "strconv"

const (
	loopbackOrigin = "http://127.0.0.1:"
	maxPort        = 65535
	maxPathLength  = 256
)

// Endpoint is a service root on this machine. Credentials are only ever sent
// to an Endpoint, and no Endpoint can name another host.
type Endpoint struct {
	port int
	path string
}

/*@
ghost
decreases
pure func hostSpec(c byte) bool { return alnumSpec(c) || c == '.' || c == '-' }

ghost
decreases
pure func pathSpec(c byte) bool { return alnumSpec(c) || c == '.' || c == '_' || c == '~' || c == '-' || c == '/' }

// Loopback holds when the text of e names 127.0.0.1 and a port, and then
// either ends or continues with a path.
ghost
decreases
pure func (e Endpoint) Loopback() bool {
	return 1 <= e.port && e.port <= maxPort && (len(e.path) == 0 || e.path[0] == '/') &&
		forall i int :: { e.path[i] } 0 <= i && i < len(e.path) ==> pathSpec(e.path[i])
}
@*/

// decimalPort reads s[from:to] as a port without a leading zero.
//
// @ requires 0 <= from && from <= to && to <= len(s)
// @ ensures ok ==> 1 <= port && port <= maxPort && from < to && s[from] != '0'
// @ ensures ok ==> forall i int :: { s[i] } from <= i && i < to ==> digitSpec(s[i])
// @ decreases
func decimalPort(s string, from, to int) (port int, ok bool) {
	if from == to || to-from > 5 || s[from] == '0' {
		return 0, false
	}
	value := 0
	// @ invariant from <= i && i <= to
	// @ invariant 0 <= value && value <= maxPort
	// @ invariant i == from ==> value == 0
	// @ invariant i > from ==> value > 0
	// @ invariant forall j int :: { s[j] } from <= j && j < i ==> digitSpec(s[j])
	// @ decreases to - i
	for i := from; i < to; i++ {
		c := s[i]
		if !isDigit(c) {
			return 0, false
		}
		value = value*10 + int(c-'0')
		if value > maxPort {
			return 0, false
		}
	}
	return value, true
}

// LocalEndpoint is the service root of a local port.
//
// @ ensures ok ==> e.Loopback()
// @ decreases
func LocalEndpoint(port int) (e Endpoint, ok bool) {
	if port < 1 || port > maxPort {
		return Endpoint{}, false
	}
	return Endpoint{port: port}, true
}

// ParseEndpoint accepts http://127.0.0.1:PORT with an optional path and drops
// a trailing slash. It refuses every other host, scheme, query and escape.
//
// @ ensures ok ==> e.Loopback()
// @ decreases
func ParseEndpoint(raw string) (e Endpoint, ok bool) {
	start := len(loopbackOrigin)
	if len(raw) <= start || len(raw) > maxPathLength || raw[:start] != loopbackOrigin {
		return Endpoint{}, false
	}
	slash := start
	// @ invariant start <= slash && slash <= len(raw)
	// @ decreases len(raw) - slash
	for slash < len(raw) && raw[slash] != '/' {
		slash++
	}
	port, valid := decimalPort(raw, start, slash)
	if !valid {
		return Endpoint{}, false
	}
	end := len(raw)
	if raw[end-1] == '/' {
		end--
	}
	path := raw[slash:end]
	if len(path) > 0 && path[0] != '/' {
		return Endpoint{}, false
	}
	// @ invariant 0 <= i && i <= len(path)
	// @ invariant forall j int :: { path[j] } 0 <= j && j < i ==> pathSpec(path[j])
	// @ decreases len(path) - i
	for i := 0; i < len(path); i++ {
		c := path[i]
		if !isAlnum(c) && c != '.' && c != '_' && c != '~' && c != '-' && c != '/' {
			return Endpoint{}, false
		}
	}
	return Endpoint{port: port, path: path}, true
}

// IsZero reports whether e is unset.
//
// @ ensures e.Loopback() ==> !res
// @ decreases
func (e Endpoint) IsZero() (res bool) { return e.port == 0 }

// Path is the part of the root after the port: empty, or starting with "/".
//
// @ ensures res == e.path
// @ decreases
func (e Endpoint) Path() (res string) { return e.path }

// String is the root without a trailing slash.
//
// @ ensures res == loopbackOrigin+digits+e.path
// @ decreases _
func (e Endpoint) String() (res string /*@, ghost digits string @*/) {
	number := strconv.Itoa(e.port)
	return loopbackOrigin + number + e.path /*@, number @*/
}

// ValidPublicHost accepts a host name with an optional port. The result can be
// placed between "https://" and a path without ending the host early.
//
// @ ensures ok ==> 0 < colon && colon <= len(s) && hostSpec(s[0]) && s[0] != '.' && s[0] != '-'
// @ ensures ok ==> forall i int :: { s[i] } 0 <= i && i < colon ==> hostSpec(s[i])
// @ ensures ok && colon < len(s) ==> s[colon] == ':' && colon+1 < len(s)
// @ ensures ok ==> forall i int :: { s[i] } colon < i && i < len(s) ==> digitSpec(s[i])
// @ decreases
func ValidPublicHost(s string) (ok bool /*@, ghost colon int @*/) {
	if len(s) == 0 || len(s) > 259 || s[0] == '.' || s[0] == '-' {
		return false /*@, 0 @*/
	}
	end := 0
	// @ invariant 0 <= end && end <= len(s)
	// @ invariant forall j int :: { s[j] } 0 <= j && j < end ==> hostSpec(s[j])
	// @ decreases len(s) - end
	for end < len(s) && s[end] != ':' {
		c := s[end]
		if !isAlnum(c) && c != '.' && c != '-' {
			return false /*@, 0 @*/
		}
		end++
	}
	if end == 0 {
		return false /*@, 0 @*/
	}
	if end == len(s) {
		return true /*@, end @*/
	}
	_, valid := decimalPort(s, end+1, len(s))
	return valid /*@, end @*/
}
