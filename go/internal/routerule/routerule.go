// +gobra

// Package routerule decides what a projected Caddy route may do. The package
// caddy renders directives; this package fixes which directives exist and
// in which order, so a route can neither skip the identity strip, reach its
// upstream before the identity gates, nor carry a header that spoofs a trusted
// identity. Every function is pure and verified with Gobra.
package routerule

import "strings"

// Auth is the closed set of route authentication modes.
type Auth int

const (
	Identity   Auth = 0
	Public     Auth = 1
	Upstream   Auth = 2
	ProxyBasic Auth = 3
)

// Kind names one step of a route's directive sequence.
type Kind int

const (
	StripIdentity         Kind = 0
	RequireHeader         Kind = 1
	ForwardAuth           Kind = 2
	DenyWithoutIdentity   Kind = 3
	DenyWithoutCapability Kind = 4
	SetRemoteHeaders      Kind = 5
	RemoveHeader          Kind = 6
	StaticHeader          Kind = 7
	StripPrefix           Kind = 8
	Proxy                 Kind = 9
	StripSession          Kind = 10
	DenyWithoutBasicAuth  Kind = 11
)

// Step is one directive. Index selects the Index-th required, removed or static
// header; the other kinds ignore it.
type Step struct {
	Kind  Kind
	Index int
}

// Shape is the part of a route that decides its directive sequence.
type Shape struct {
	Auth                    Auth
	Require, Remove, Static int
	Prefix                  bool
}

// Fault names the first reason a route is refused.
type Fault int

const (
	FaultNone Fault = iota
	FaultAuthMode
	FaultStaticLead
	FaultStaticIdentity
	FaultTrustedAuth
	FaultTrustedUnknown
	FaultOnDemandUpstream
	FaultStaticAuthorization
)

/*@
ghost
decreases
pure func authSpec(mode string) Auth {
	return mode == "identity" ? Identity : mode == "public" ? Public : mode == "proxy-basic" ? ProxyBasic : Upstream
}

ghost
decreases
pure func ModeSpec(mode string) bool {
	return mode == "identity" || mode == "public" || mode == "upstream" || mode == "proxy-basic"
}

ghost
decreases
pure func gatedSpec(a Auth) bool {
	return a == Identity || a == ProxyBasic
}

ghost
decreases
pure func validShape(s Shape) bool {
	return 0 <= s.Require && 0 <= s.Remove && 0 <= s.Static &&
		(s.Auth == Identity || s.Auth == Public || s.Auth == Upstream || s.Auth == ProxyBasic)
}

// sessionSpec is the position after the header gates and the identity block,
// where the session of the browser is dropped.
ghost
decreases
pure func sessionSpec(s Shape) int {
	return gatedSpec(s.Auth) ? s.Require + 6 : s.Require + 1
}

ghost
decreases
pure func baseSpec(s Shape) int {
	return sessionSpec(s) + 1
}

ghost
decreases
pure func lenSpec(s Shape) int {
	return baseSpec(s) + s.Remove + s.Static + (s.Prefix ? 2 : 1)
}

ghost
decreases
pure func blockSpec(s Shape, k int) Step {
	return k == s.Require + 1 ? Step{StripIdentity, 0} :
		k == s.Require + 2 ? Step{ForwardAuth, 0} :
		k == s.Require + 3 ? Step{DenyWithoutIdentity, 0} :
		k == s.Require + 4 ? Step{DenyWithoutCapability, 0} :
		s.Auth == Identity ? Step{SetRemoteHeaders, 0} :
		Step{DenyWithoutBasicAuth, 0}
}

ghost
decreases
pure func tailSpec(s Shape, k int) Step {
	return k < baseSpec(s) + s.Remove ? Step{RemoveHeader, k - baseSpec(s)} :
		k < baseSpec(s) + s.Remove + s.Static ? Step{StaticHeader, k - baseSpec(s) - s.Remove} :
		s.Prefix && k == baseSpec(s) + s.Remove + s.Static ? Step{StripPrefix, 0} :
		Step{Proxy, 0}
}

// atSpec is the k-th directive of a route with shape s.
ghost
decreases
pure func atSpec(s Shape, k int) Step {
	return k == 0 ? Step{StripIdentity, 0} :
		k <= s.Require ? Step{RequireHeader, k - 1} :
		k == sessionSpec(s) ? Step{StripSession, 0} :
		gatedSpec(s.Auth) && k < sessionSpec(s) ? blockSpec(s, k) :
		tailSpec(s, k)
}

// Plan facts. Every route strips identity first and proxies last, exactly once;
// the forward-auth directives exist only on gated (identity or proxy-basic)
// routes, once each, in order before the session drop and proxy.
ghost
requires validShape(s)
ensures lenSpec(s) >= 2
ensures atSpec(s, 0) == Step{StripIdentity, 0}
ensures atSpec(s, lenSpec(s) - 1) == Step{Proxy, 0}
ensures forall k int :: { atSpec(s, k) } 0 <= k && k < lenSpec(s) - 1 ==> atSpec(s, k).Kind != Proxy
ensures forall k int :: { atSpec(s, k) } 0 <= k && k < lenSpec(s) && atSpec(s, k).Kind == StripIdentity ==>
	k == 0 || (gatedSpec(s.Auth) && k == s.Require + 1)
ensures forall k int :: { atSpec(s, k) } 0 <= k && k < lenSpec(s) ==>
	(atSpec(s, k).Kind == ForwardAuth ==> gatedSpec(s.Auth) && k == s.Require + 2) &&
	(atSpec(s, k).Kind == DenyWithoutIdentity ==> gatedSpec(s.Auth) && k == s.Require + 3) &&
	(atSpec(s, k).Kind == DenyWithoutCapability ==> gatedSpec(s.Auth) && k == s.Require + 4) &&
	(atSpec(s, k).Kind == SetRemoteHeaders ==> s.Auth == Identity && k == s.Require + 5) &&
	(atSpec(s, k).Kind == DenyWithoutBasicAuth ==> s.Auth == ProxyBasic && k == s.Require + 5)
ensures gatedSpec(s.Auth) ==> atSpec(s, s.Require + 2).Kind == ForwardAuth && atSpec(s, s.Require + 3).Kind == DenyWithoutIdentity &&
	atSpec(s, s.Require + 4).Kind == DenyWithoutCapability
ensures s.Auth == Identity ==> atSpec(s, s.Require + 5).Kind == SetRemoteHeaders
ensures s.Auth == ProxyBasic ==> atSpec(s, s.Require + 5).Kind == DenyWithoutBasicAuth
ensures gatedSpec(s.Auth) ==> s.Require + 5 < lenSpec(s) - 1
ensures s.Require < sessionSpec(s) && sessionSpec(s) < lenSpec(s) - 1
ensures gatedSpec(s.Auth) ==> s.Require + 2 < sessionSpec(s)
ensures forall k int :: { atSpec(s, k) } 0 <= k && k < lenSpec(s) ==>
	((atSpec(s, k).Kind == StripSession) == (k == sessionSpec(s)))
decreases
func planFacts(s Shape) {}

ghost
decreases
pure func lowerSpec(c byte) byte { return 'A' <= c && c <= 'Z' ? c + 32 : c }

// foldSpec compares ASCII names ignoring case, as HTTP header names are.
ghost
decreases
pure func foldSpec(a, b string) bool {
	return len(a) == len(b) && forall i int :: { a[i] } 0 <= i && i < len(a) ==> lowerSpec(a[i]) == lowerSpec(b[i])
}

ghost
requires acc(registry, _)
decreases
pure func hasFold(registry []string, h string) bool {
	return exists j int :: { registry[j] } 0 <= j && j < len(registry) && foldSpec(registry[j], h)
}

ghost
requires acc(registry, _)
decreases
pure func hasExact(registry []string, h string) bool {
	return exists j int :: { registry[j] } 0 <= j && j < len(registry) && registry[j] == h
}

ghost
decreases
pure func headerByteSpec(c byte) byte { return c == '_' ? '-' : lowerSpec(c) }

ghost
decreases
pure func headerPrefixSpec(name, prefix string) bool {
	return len(name) >= len(prefix) && forall i int :: { prefix[i] } 0 <= i && i < len(prefix) ==>
		headerByteSpec(name[i]) == headerByteSpec(prefix[i])
}

ghost
requires acc(registry, _)
decreases
pure func hasHeaderAlias(registry []string, name string) bool {
	return exists j int :: { registry[j] } 0 <= j && j < len(registry) &&
		len(registry[j]) == len(name) && headerPrefixSpec(name, registry[j])
}

ghost
decreases
pure func forwardingHeader(name string) bool {
	return headerPrefixSpec(name, "Remote-") || headerPrefixSpec(name, "X-Authentik-") ||
		(len(name) == len("Forwarded") && headerPrefixSpec(name, "Forwarded")) ||
		(len(name) == len("X-Real-IP") && headerPrefixSpec(name, "X-Real-IP")) ||
		(len(name) == len("X-Rewrite-Url") && headerPrefixSpec(name, "X-Rewrite-Url")) ||
		headerPrefixSpec(name, "X-Forwarded-") || headerPrefixSpec(name, "X-Original-")
}

// staticSpec holds for a request header a route may set itself.
ghost
requires acc(registry, _)
decreases
pure func staticSpec(name string, registry []string) bool {
	return len(name) > 0 && name[0] != '+' && name[0] != '-' && name[0] != '?' &&
		!hasHeaderAlias(registry, name) && !forwardingHeader(name)
}

ghost
requires 0 <= k && k < 10
decreases
pure func requiredAt(k int) string {
	return k == 0 ? "Remote-User" : k == 1 ? "Remote-Groups" : k == 2 ? "Remote-Name" :
		k == 3 ? "Remote-Email" : k == 4 ? "Remote-UID" : k == 5 ? "X-Authentik-Username" :
		k == 6 ? "X-Authentik-Groups" : k == 7 ? "X-Authentik-Name" : k == 8 ? "X-Authentik-Email" :
		"X-Authentik-Uid"
}

ghost
decreases
pure func idByteSpec(c byte) bool { return ('a' <= c && c <= 'z') || ('0' <= c && c <= '9') || c == '-' }

// IDSpec is the service and route identifier grammar ^[a-z][a-z0-9-]{0,63}$.
ghost
decreases
pure func IDSpec(s string) bool {
	return 1 <= len(s) && len(s) <= 64 && 'a' <= s[0] && s[0] <= 'z' &&
		forall i int :: { s[i] } 1 <= i && i < len(s) ==> idByteSpec(s[i])
}

ghost
decreases
pure func pipeFree(s string) bool {
	return forall i int :: { s[i] } 0 <= i && i < len(s) ==> s[i] != '|'
}

ghost
decreases
pure func entryGrants(entry, capability, admin string) bool {
	return entry == capability || entry == admin
}

// GrantSpec holds when one whole "|"-separated entry of groups is the route's
// capability or the administrator group.
ghost
decreases
pure func GrantSpec(groups, capability, admin string) bool {
	return exists i int :: { strings.SplitSpec(groups, "|")[i] } 0 <= i && i < len(strings.SplitSpec(groups, "|")) &&
		entryGrants(strings.SplitSpec(groups, "|")[i], capability, admin)
}
@*/

// ParseAuth admits exactly the four authentication modes.
//
// @ ensures ok == ModeSpec(mode)
// @ ensures ok ==> res == authSpec(mode)
// @ decreases
func ParseAuth(mode string) (res Auth, ok bool) {
	switch mode {
	case "identity":
		return Identity, true
	case "public":
		return Public, true
	case "upstream":
		return Upstream, true
	case "proxy-basic":
		return ProxyBasic, true
	}
	return Public, false
}

// Len is the number of directives of a route.
//
// @ requires validShape(s)
// @ ensures res == lenSpec(s)
// @ decreases
func Len(s Shape) (res int) {
	res = s.Require + 2
	if s.Auth == Identity || s.Auth == ProxyBasic {
		res += 5
	}
	res += s.Remove + s.Static + 1
	if s.Prefix {
		res++
	}
	return res
}

// At is the k-th directive of a route, for k below Len. planFacts proves the
// order for every shape: identity is stripped first, the proxy comes last and
// exactly once, the forward-auth directives exist only on identity and
// proxy-basic routes, once each, before the proxy, and the session is dropped
// between the two.
//
// @ requires validShape(s) && 0 <= k && k < lenSpec(s)
// @ ensures res == atSpec(s, k)
// @ decreases
func At(s Shape, k int) (res Step) {
	if k == 0 {
		return Step{StripIdentity, 0}
	}
	if k <= s.Require {
		return Step{RequireHeader, k - 1}
	}
	base := s.Require + 1
	if s.Auth == Identity || s.Auth == ProxyBasic {
		base += 5
		if k < base {
			switch k - s.Require {
			case 1:
				return Step{StripIdentity, 0}
			case 2:
				return Step{ForwardAuth, 0}
			case 3:
				return Step{DenyWithoutIdentity, 0}
			case 4:
				return Step{DenyWithoutCapability, 0}
			}
			if s.Auth == Identity {
				return Step{SetRemoteHeaders, 0}
			}
			return Step{DenyWithoutBasicAuth, 0}
		}
	}
	if k == base {
		return Step{StripSession, 0}
	}
	base++
	if k < base+s.Remove {
		return Step{RemoveHeader, k - base}
	}
	if k < base+s.Remove+s.Static {
		return Step{StaticHeader, k - base - s.Remove}
	}
	if s.Prefix && k == base+s.Remove+s.Static {
		return Step{StripPrefix, 0}
	}
	return Step{Proxy, 0}
}

// FindFold returns the index of the registry entry equal to h ignoring ASCII
// case, or -1.
//
// @ requires acc(registry, 1/4)
// @ ensures acc(registry, 1/4)
// @ ensures 0 <= at ==> at < len(registry) && foldSpec(registry[at], h)
// @ ensures at < 0 ==> !hasFold(registry, h)
// @ decreases
func FindFold(registry []string, h string) (at int) {
	// @ invariant acc(registry, 1/4)
	// @ invariant 0 <= i && i <= len(registry)
	// @ invariant forall j int :: { registry[j] } 0 <= j && j < i ==> !foldSpec(registry[j], h)
	// @ decreases len(registry) - i
	for i := 0; i < len(registry); i++ {
		if foldEqual(registry[i], h) {
			return i
		}
	}
	return -1
}

// FindExact returns the index of the registry entry equal to h, or -1.
//
// @ requires acc(registry, 1/4)
// @ ensures acc(registry, 1/4)
// @ ensures 0 <= at ==> at < len(registry) && registry[at] == h
// @ ensures at < 0 ==> !hasExact(registry, h)
// @ decreases
func FindExact(registry []string, h string) (at int) {
	// @ invariant acc(registry, 1/4)
	// @ invariant 0 <= i && i <= len(registry)
	// @ invariant forall j int :: { registry[j] } 0 <= j && j < i ==> registry[j] != h
	// @ decreases len(registry) - i
	for i := 0; i < len(registry); i++ {
		if registry[i] == h {
			return i
		}
	}
	return -1
}

// @ ensures res == lowerSpec(c)
// @ decreases
func lower(c byte) (res byte) {
	if 'A' <= c && c <= 'Z' {
		return c + 32
	}
	return c
}

// @ ensures res == foldSpec(a, b)
// @ decreases
func foldEqual(a, b string) (res bool) {
	if len(a) != len(b) {
		return false
	}
	// @ invariant 0 <= i && i <= len(a) && len(a) == len(b)
	// @ invariant forall j int :: { a[j] } 0 <= j && j < i ==> lowerSpec(a[j]) == lowerSpec(b[j])
	// @ decreases len(a) - i
	for i := 0; i < len(a); i++ {
		if lower(a[i]) != lower(b[i]) {
			return false
		}
	}
	return true
}

// @ ensures res == headerByteSpec(c)
// @ decreases
func headerByte(c byte) (res byte) {
	if c == '_' {
		return '-'
	}
	return lower(c)
}

// @ ensures res == headerPrefixSpec(name, prefix)
// @ decreases
func headerPrefix(name, prefix string) (res bool) {
	if len(name) < len(prefix) {
		return false
	}
	// @ invariant 0 <= i && i <= len(prefix) && len(prefix) <= len(name)
	// @ invariant forall j int :: { prefix[j] } 0 <= j && j < i ==> headerByteSpec(name[j]) == headerByteSpec(prefix[j])
	// @ decreases len(prefix) - i
	for i := 0; i < len(prefix); i++ {
		if headerByte(name[i]) != headerByte(prefix[i]) {
			return false
		}
	}
	return true
}

// @ requires acc(registry, 1/4)
// @ ensures acc(registry, 1/4)
// @ ensures !res ==> !hasHeaderAlias(registry, name) && !forwardingHeader(name)
// @ decreases
func reservedStaticHeader(registry []string, name string) (res bool) {
	if headerPrefix(name, "Remote-") || headerPrefix(name, "X-Authentik-") ||
		len(name) == len("Forwarded") && headerPrefix(name, "Forwarded") ||
		len(name) == len("X-Real-IP") && headerPrefix(name, "X-Real-IP") ||
		len(name) == len("X-Rewrite-Url") && headerPrefix(name, "X-Rewrite-Url") ||
		headerPrefix(name, "X-Forwarded-") || headerPrefix(name, "X-Original-") {
		return true
	}
	// @ invariant acc(registry, 1/4)
	// @ invariant !forwardingHeader(name) && 0 <= i && i <= len(registry)
	// @ invariant forall j int :: { registry[j] } 0 <= j && j < i ==> len(registry[j]) != len(name) || !headerPrefixSpec(name, registry[j])
	// @ decreases len(registry) - i
	for i := 0; i < len(registry); i++ {
		if len(registry[i]) == len(name) && headerPrefix(name, registry[i]) {
			return true
		}
	}
	return false
}

// Admit refuses every route a registry-aware policy must not render: an
// unknown auth mode, an on-demand route that authenticates upstream, a static
// request header that could overwrite or spoof a registered identity header,
// and trusted identity headers on a route that does not authenticate identity.
// at is the index of the offending static or trusted header, else -1.
//
// @ requires acc(fixed, 1/2) && acc(claimed, 1/2) && acc(registry, 1/2)
// @ requires 0 <= nRequire && 0 <= nRemove
// @ ensures acc(fixed, 1/2) && acc(claimed, 1/2) && acc(registry, 1/2)
// @ ensures (f == FaultNone) ==> ModeSpec(mode) && s.Auth == authSpec(mode) && validShape(s)
// @ ensures f == FaultNone ==> !(onDemand && s.Auth == Upstream)
// @ ensures f == FaultNone ==> s.Require == nRequire && s.Remove == nRemove && s.Static == len(fixed) && s.Prefix == prefix
// @ ensures f == FaultNone ==> forall k int :: { fixed[k] } 0 <= k && k < len(fixed) ==> staticSpec(fixed[k], registry)
// @ ensures f == FaultNone && s.Auth == ProxyBasic ==> forall k int :: { fixed[k] } 0 <= k && k < len(fixed) ==> !foldSpec(fixed[k], "Authorization")
// @ ensures f == FaultNone ==> len(claimed) == 0 || s.Auth == Identity
// @ ensures f == FaultNone ==> forall k int :: { claimed[k] } 0 <= k && k < len(claimed) ==> hasExact(registry, claimed[k])
// @ ensures !ModeSpec(mode) ==> f == FaultAuthMode
// @ ensures f != FaultNone && f != FaultAuthMode && f != FaultOnDemandUpstream && f != FaultTrustedAuth ==> 0 <= at
// @ decreases
func Admit(mode string, onDemand bool, fixed, claimed, registry []string, nRequire, nRemove int, prefix bool) (s Shape, f Fault, at int) {
	auth, ok := ParseAuth(mode)
	if !ok {
		return Shape{}, FaultAuthMode, -1
	}
	// @ invariant acc(fixed, 1/2) && acc(registry, 1/2)
	// @ invariant 0 <= i && i <= len(fixed)
	// @ invariant forall j int :: { fixed[j] } 0 <= j && j < i ==> staticSpec(fixed[j], registry)
	// @ invariant auth == ProxyBasic ==> forall j int :: { fixed[j] } 0 <= j && j < i ==> !foldSpec(fixed[j], "Authorization")
	// @ decreases len(fixed) - i
	for i := 0; i < len(fixed); i++ {
		name := fixed[i]
		if len(name) == 0 || name[0] == '+' || name[0] == '-' || name[0] == '?' {
			return Shape{}, FaultStaticLead, i
		}
		if reservedStaticHeader(registry, name) {
			return Shape{}, FaultStaticIdentity, i
		}
		if auth == ProxyBasic && foldEqual(name, "Authorization") {
			return Shape{}, FaultStaticAuthorization, i
		}
		// @ assert staticSpec(fixed[i], registry)
	}
	if len(claimed) != 0 && auth != Identity {
		return Shape{}, FaultTrustedAuth, -1
	}
	// @ invariant acc(claimed, 1/2) && acc(registry, 1/2) && acc(fixed, 1/2)
	// @ invariant forall j int :: { fixed[j] } 0 <= j && j < len(fixed) ==> staticSpec(fixed[j], registry)
	// @ invariant auth == ProxyBasic ==> forall j int :: { fixed[j] } 0 <= j && j < len(fixed) ==> !foldSpec(fixed[j], "Authorization")
	// @ invariant 0 <= i && i <= len(claimed)
	// @ invariant forall j int :: { claimed[j] } 0 <= j && j < i ==> hasExact(registry, claimed[j])
	// @ decreases len(claimed) - i
	for i := 0; i < len(claimed); i++ {
		if FindExact(registry, claimed[i]) < 0 {
			return Shape{}, FaultTrustedUnknown, i
		}
	}
	if onDemand && auth == Upstream {
		return Shape{}, FaultOnDemandUpstream, -1
	}
	return Shape{auth, nRequire, nRemove, len(fixed), prefix}, FaultNone, -1
}

// RequiredHeaders lists the headers an identity route writes or copies. A
// registry that omits one would let a client supply it on routes that do not
// overwrite it.
//
// @ ensures acc(res) && len(res) == 10
// @ ensures forall k int :: { res[k] } 0 <= k && k < 10 ==> res[k] == requiredAt(k)
// @ decreases
func RequiredHeaders() (res []string) {
	return []string{"Remote-User", "Remote-Groups", "Remote-Name", "Remote-Email", "Remote-UID",
		"X-Authentik-Username", "X-Authentik-Groups", "X-Authentik-Name", "X-Authentik-Email", "X-Authentik-Uid"}
}

// Covers reports whether the registry names every required header.
//
// @ requires acc(registry, 1/2)
// @ ensures acc(registry, 1/2)
// @ ensures res ==> forall k int :: { requiredAt(k) } 0 <= k && k < 10 ==> hasFold(registry, requiredAt(k))
// @ decreases
func Covers(registry []string) (res bool) {
	required := RequiredHeaders()
	// @ invariant acc(required, 1/2) && acc(registry, 1/2)
	// @ invariant forall j int :: { required[j] } 0 <= j && j < 10 ==> required[j] == requiredAt(j)
	// @ invariant 0 <= i && i <= 10
	// @ invariant forall j int :: { requiredAt(j) } 0 <= j && j < i ==> hasFold(registry, requiredAt(j))
	// @ decreases 10 - i
	for i := 0; i < 10; i++ {
		if FindFold(registry, required[i]) < 0 {
			return false
		}
		// @ assert hasFold(registry, requiredAt(i))
	}
	return true
}

// ValidID reports the service and route identifier grammar.
//
// @ ensures res == IDSpec(s)
// @ decreases
func ValidID(s string) (res bool) {
	if len(s) < 1 || len(s) > 64 || s[0] < 'a' || s[0] > 'z' {
		return false
	}
	// @ invariant 1 <= i && i <= len(s)
	// @ invariant forall j int :: { s[j] } 1 <= j && j < i ==> idByteSpec(s[j])
	// @ decreases len(s) - i
	for i := 1; i < len(s); i++ {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}

// NoPipe reports that s contains no "|", so it cannot span two group entries.
//
// @ ensures res == pipeFree(s)
// @ decreases
func NoPipe(s string) (res bool) {
	// @ invariant 0 <= i && i <= len(s)
	// @ invariant forall j int :: { s[j] } 0 <= j && j < i ==> s[j] != '|'
	// @ decreases len(s) - i
	for i := 0; i < len(s); i++ {
		if s[i] == '|' {
			return false
		}
	}
	return true
}

// OwnCapability extracts id from the capability "application.<service>.<id>"
// of this very service and refuses anything else. The literal prefix is not
// visible to the verifier byte by byte, so the absence of "|" is checked on the
// whole capability.
//
// @ ensures ok ==> IDSpec(service) && IDSpec(id) && pipeFree(required)
// @ ensures ok ==> len("application."+service+".") < len(required)
// @ ensures ok ==> required[:len("application."+service+".")] == "application."+service+"."
// @ ensures ok ==> id == required[len("application."+service+"."):]
// @ decreases
func OwnCapability(required, service string) (id string, ok bool) {
	prefix := "application." + service + "."
	if !ValidID(service) || len(required) <= len(prefix) || required[:len(prefix)] != prefix {
		return "", false
	}
	id = required[len(prefix):]
	if !ValidID(id) || !NoPipe(required) {
		return "", false
	}
	return id, true
}

// GroupsGrant reports whether a "|"-separated X-Authentik-Groups value names
// the capability or the administrator group as a whole entry. Authentik
// separates groups only with "|", so "x, nas_admin" never grants.
//
// @ ensures res == GrantSpec(groups, capability, admin)
// @ decreases
func GroupsGrant(groups, capability, admin string) (res bool) {
	items := strings.Split(groups, "|")
	// @ invariant forall j int :: { &items[j] } 0 <= j && j < len(items) ==> acc(&items[j])
	// @ invariant len(items) == len(strings.SplitSpec(groups, "|"))
	// @ invariant forall j int :: { &items[j] } 0 <= j && j < len(items) ==> items[j] == strings.SplitSpec(groups, "|")[j]
	// @ invariant 0 <= i && i <= len(items)
	// @ invariant forall j int :: { strings.SplitSpec(groups, "|")[j] } 0 <= j && j < i ==> !entryGrants(strings.SplitSpec(groups, "|")[j], capability, admin)
	// @ decreases len(items) - i
	for i := 0; i < len(items); i++ {
		if items[i] == capability || items[i] == admin {
			// @ assert entryGrants(strings.SplitSpec(groups, "|")[i], capability, admin)
			return true
		}
	}
	return false
}

// SignInName names the provider, the application and the client of a service in
// Authentik. Portal tiles start with "v2-", so none of them has such a name.
//
// @ ensures ok == IDSpec(service)
// @ ensures ok ==> name == "sso-" + service
// @ decreases
func SignInName(service string) (name string, ok bool) {
	if !ValidID(service) {
		return "", false
	}
	return "sso-" + service, true
}

// SignInOwner returns the service of a sign-in and refuses every other name.
//
// @ ensures ok ==> IDSpec(service) && len(name) > 4 && name[:4] == "sso-" && service == name[4:]
// @ decreases
func SignInOwner(name string) (service string, ok bool) {
	if len(name) <= 4 || name[:4] != "sso-" || !ValidID(name[4:]) {
		return "", false
	}
	return name[4:], true
}

// ScimProvider names the SCIM provider of a service in Authentik. A service ID
// has no dot, so the name is never that of a sign-in or of another service.
//
// @ ensures ok == IDSpec(service)
// @ ensures ok ==> name == "scim." + service
// @ decreases
func ScimProvider(service string) (name string, ok bool) {
	if !ValidID(service) {
		return "", false
	}
	return "scim." + service, true
}

// ScimOwner returns the service of a SCIM provider and refuses every other name.
//
// @ ensures ok ==> IDSpec(service) && len(name) > 5 && name[:5] == "scim." && service == name[5:]
// @ decreases
func ScimOwner(name string) (service string, ok bool) {
	if len(name) <= 5 || name[:5] != "scim." || !ValidID(name[5:]) {
		return "", false
	}
	return name[5:], true
}

// LDAPProvider names the LDAP provider of a service in Authentik. A service ID
// has no dot, so the name is never that of a sign-in or of another service.
//
// @ ensures ok == IDSpec(service)
// @ ensures ok ==> name == "ldap." + service
// @ decreases
func LDAPProvider(service string) (name string, ok bool) {
	if !ValidID(service) {
		return "", false
	}
	return "ldap." + service, true
}

// LDAPOwner returns the service of an LDAP provider and refuses every other name.
//
// @ ensures ok ==> IDSpec(service) && len(name) > 5 && name[:5] == "ldap." && service == name[5:]
// @ decreases
func LDAPOwner(name string) (service string, ok bool) {
	if len(name) <= 5 || name[:5] != "ldap." || !ValidID(name[5:]) {
		return "", false
	}
	return name[5:], true
}

// LDAPBaseDN derives a unique LDAP base DN for one service. Because IDSpec
// admits only lowercase letters, digits and hyphens, the DN cannot contain
// separators or escapes and two services never share a tree.
//
// @ ensures ok == IDSpec(service)
// @ ensures ok ==> dn == "dc=" + service + ",dc=nas"
// @ decreases
func LDAPBaseDN(service string) (dn string, ok bool) {
	if !ValidID(service) {
		return "", false
	}
	return "dc=" + service + ",dc=nas", true
}

// ProxyBasicProvider names the proxy provider of a service in Authentik.
//
// @ ensures ok == IDSpec(service)
// @ ensures ok ==> name == "proxy." + service
// @ decreases
func ProxyBasicProvider(service string) (name string, ok bool) {
	if !ValidID(service) {
		return "", false
	}
	return "proxy." + service, true
}

// ProxyBasicOwner returns the service of a proxy-basic provider and refuses
// every other name.
//
// @ ensures ok ==> IDSpec(service) && len(name) > 6 && name[:6] == "proxy." && service == name[6:]
// @ decreases
func ProxyBasicOwner(name string) (service string, ok bool) {
	if len(name) <= 6 || name[:6] != "proxy." || !ValidID(name[6:]) {
		return "", false
	}
	return name[6:], true
}

// BasicAuthAttributes derives the Authentik user attribute keys that hold one
// service's HTTP Basic username and password. Because IDSpec forbids ".", two
// services can never read each other's credentials or unrelated user attributes.
//
// @ ensures ok == IDSpec(service)
// @ ensures ok ==> userAttr == "nas.basic." + service + ".username" && passAttr == "nas.basic." + service + ".password"
// @ decreases
func BasicAuthAttributes(service string) (userAttr, passAttr string, ok bool) {
	if !ValidID(service) {
		return "", "", false
	}
	return "nas.basic." + service + ".username", "nas.basic." + service + ".password", true
}

// Serves reports whether a route at base also answers at path: at base itself
// and below it, but not at a longer name that only starts the same way.
//
// @ ensures ok ==> len(base) > 0 && len(base) <= len(path) && path[:len(base)] == base
// @ ensures ok ==> len(path) == len(base) || base[len(base)-1] == '/' || path[len(base)] == '/'
// @ decreases
func Serves(base, path string) (ok bool) {
	if len(base) == 0 || len(path) < len(base) || path[:len(base)] != base {
		return false
	}
	return len(path) == len(base) || base[len(base)-1] == '/' || path[len(base)] == '/'
}
