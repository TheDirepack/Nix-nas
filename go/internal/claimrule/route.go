package claimrule

import (
	"github.com/TheDirepack/Nix-nas/go/internal/routerule"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

// OutpostPrefix is the Authentik outpost path, which no route may claim.
const OutpostPrefix = "/outpost.goauthentik.io"

// RouteFault is the first reason a declared route path is refused.
type RouteFault int

const (
	RouteOK RouteFault = iota
	RouteRelative
	RouteUnsafe
	RouteEncoding
	RouteUnsafeDecoded
	RouteDot
)

/*@
ghost
decreases
pure func asciiUnsafe(c byte) bool {
	return c < 0x20 || c == 0x7f || c == ' ' || c == '*' || c == '?' || c == '#' || c == '\\' || c == '{' || c == '}'
}

// unsafeAt holds when a control, ASCII space or wildcard byte, or the UTF-8
// encoding of a Unicode space, starts at i.
ghost
decreases
pure func unsafeAt(s string, i int) bool {
	return 0 <= i && i < len(s) && (asciiUnsafe(s[i]) ||
		(s[i] == 0xC2 && i+1 < len(s) && (s[i+1] == 0x85 || s[i+1] == 0xA0)) ||
		(s[i] == 0xE1 && i+2 < len(s) && s[i+1] == 0x9A && s[i+2] == 0x80) ||
		(s[i] == 0xE2 && i+2 < len(s) && s[i+1] == 0x80 &&
			((0x80 <= s[i+2] && s[i+2] <= 0x8A) || s[i+2] == 0xA8 || s[i+2] == 0xA9 || s[i+2] == 0xAF)) ||
		(s[i] == 0xE2 && i+2 < len(s) && s[i+1] == 0x81 && s[i+2] == 0x9F) ||
		(s[i] == 0xE3 && i+2 < len(s) && s[i+1] == 0x80 && s[i+2] == 0x80))
}

ghost
decreases
pure func UnsafeSpec(s string) bool {
	return exists i int :: { unsafeAt(s, i) } 0 <= i && i < len(s) && unsafeAt(s, i)
}

ghost
decreases
pure func RouteSpec(raw, decoded string, decodeOK bool) RouteFault {
	return (len(raw) == 0 || raw[0] != '/') ? RouteRelative :
		UnsafeSpec(raw) ? RouteUnsafe :
		!decodeOK ? RouteEncoding :
		UnsafeSpec(decoded) ? RouteUnsafeDecoded :
		HasDotSegmentSpec(decoded) ? RouteDot :
		RouteOK
}
@*/

// @ requires 0 <= i && i < len(s)
// @ ensures res == unsafeAt(s, i)
// @ decreases
func unsafeByte(s string, i int) (res bool) {
	c := s[i]
	if c < 0x20 || c == 0x7f || c == ' ' || c == '*' || c == '?' || c == '#' || c == '\\' || c == '{' || c == '}' {
		return true
	}
	switch c {
	case 0xC2:
		return i+1 < len(s) && (s[i+1] == 0x85 || s[i+1] == 0xA0)
	case 0xE1:
		return i+2 < len(s) && s[i+1] == 0x9A && s[i+2] == 0x80
	case 0xE2:
		if i+2 >= len(s) {
			return false
		}
		if s[i+1] == 0x80 {
			return (0x80 <= s[i+2] && s[i+2] <= 0x8A) || s[i+2] == 0xA8 || s[i+2] == 0xA9 || s[i+2] == 0xAF
		}
		return s[i+1] == 0x81 && s[i+2] == 0x9F
	case 0xE3:
		return i+2 < len(s) && s[i+1] == 0x80 && s[i+2] == 0x80
	}
	return false
}

// Unsafe reports whether s holds a control byte, a space of any Unicode
// width, one of the wildcard characters * ? # and backslash, or a brace, which
// Caddy expands as a placeholder.
//
// @ ensures res == UnsafeSpec(s)
// @ decreases
func Unsafe(s string) (res bool) {
	// @ invariant 0 <= i && i <= len(s)
	// @ invariant forall j int :: { unsafeAt(s, j) } 0 <= j && j < i ==> !unsafeAt(s, j)
	// @ decreases len(s) - i
	for i := 0; i < len(s); i++ {
		if unsafeByte(s, i) {
			return true
		}
	}
	return false
}

// DotSegment reports whether s has a component equal to "." or "..".
//
// @ ensures res == HasDotSegmentSpec(s)
// @ decreases
func DotSegment(s string) (res bool) {
	// @ invariant 0 <= i && i <= len(s)
	// @ invariant forall j int :: { DotSegmentAt(s, j) } 0 <= j && j < i ==> !DotSegmentAt(s, j)
	// @ decreases len(s) - i
	for i := 0; i < len(s); i++ {
		if (i == 0 || s[i-1] == '/') && s[i] == '.' &&
			(i+1 == len(s) || s[i+1] == '/' || (s[i+1] == '.' && (i+2 == len(s) || s[i+2] == '/'))) {
			// @ assert DotSegmentAt(s, i)
			return true
		}
	}
	return false
}

// Route checks a declared route path and its percent-decoded form (decodeOK
// is false when decoding failed or produced invalid UTF-8). An admitted path
// starts at the root and neither form carries a control byte, space, wildcard
// or dot component, so no escape can smuggle a traversal or a separator
// past the check.
//
// @ ensures res == RouteSpec(raw, decoded, decodeOK)
// @ ensures res == RouteOK ==> len(raw) > 0 && raw[0] == '/' && decodeOK && !UnsafeSpec(raw) && !UnsafeSpec(decoded) && !HasDotSegmentSpec(decoded)
// @ decreases
func Route(raw, decoded string, decodeOK bool) (res RouteFault) {
	if len(raw) == 0 || raw[0] != '/' {
		return RouteRelative
	}
	if Unsafe(raw) {
		return RouteUnsafe
	}
	if !decodeOK {
		return RouteEncoding
	}
	if Unsafe(decoded) {
		return RouteUnsafeDecoded
	}
	if DotSegment(decoded) {
		return RouteDot
	}
	return RouteOK
}

// Outpost reports whether a canonical route is the Authentik outpost prefix
// or below it.
//
// @ ensures res == BeneathSpec(OutpostPrefix, canonical)
// @ decreases
func Outpost(canonical string) (res bool) {
	_ = syspath.MustAbs("/outpost.goauthentik.io")
	return Beneath(OutpostPrefix, canonical)
}

/*@
ghost
decreases
pure func ApplianceSpec(canonical string) bool {
	return canonical == "/" || BeneathSpec("/identity", canonical) || BeneathSpec("/flows", canonical) ||
		BeneathSpec("/setup", canonical) || BeneathSpec("/settings", canonical) || BeneathSpec("/unlock", canonical) ||
		BeneathSpec("/cockpit", canonical) || BeneathSpec("/metrics", canonical) || BeneathSpec("/victoriametrics", canonical) ||
		BeneathSpec("/alerts", canonical) || BeneathSpec("/notifications", canonical) ||
		BeneathSpec("/mcp", canonical) || BeneathSpec("/.well-known/oauth-protected-resource", canonical)
}
@*/

// Appliance reports whether a route on the main site would hide a page of the
// appliance itself: its home page, sign-in, setup, unlocking, Cockpit and the
// monitoring pages.
//
// @ ensures res == ApplianceSpec(canonical)
// @ decreases
func Appliance(canonical string) (res bool) {
	_ = syspath.MustAbs("/identity")
	_ = syspath.MustAbs("/flows")
	_ = syspath.MustAbs("/setup")
	_ = syspath.MustAbs("/settings")
	_ = syspath.MustAbs("/unlock")
	_ = syspath.MustAbs("/cockpit")
	_ = syspath.MustAbs("/metrics")
	_ = syspath.MustAbs("/victoriametrics")
	_ = syspath.MustAbs("/alerts")
	_ = syspath.MustAbs("/notifications")
	_ = syspath.MustAbs("/mcp")
	_ = syspath.MustAbs("/.well-known/oauth-protected-resource")
	return canonical == "/" || Beneath("/identity", canonical) || Beneath("/flows", canonical) ||
		Beneath("/setup", canonical) || Beneath("/settings", canonical) || Beneath("/unlock", canonical) ||
		Beneath("/cockpit", canonical) || Beneath("/metrics", canonical) || Beneath("/victoriametrics", canonical) ||
		Beneath("/alerts", canonical) || Beneath("/notifications", canonical) ||
		Beneath("/mcp", canonical) || Beneath("/.well-known/oauth-protected-resource", canonical)
}

// RegisterFault is the first reason a canonical route is refused by the
// routes already registered on the same site.
type RegisterFault int

const (
	RegisterOK RegisterFault = iota
	RegisterConflict
)

// CockpitSocketRoot contains the sockets that lead to the privileged bridge.
const CockpitSocketRoot = "/run/nas-cockpit-sso"

// ApplianceSocketRoots lists Unix sockets and socket directories reserved to the appliance.
//
// @ decreases
func ApplianceSocketRoots() []string {
	return []string{
		CockpitSocketRoot, "/run/caddy", "/run/nas-mcp.sock", "/run/nas-unlock", "/run/nas-setup-api",
		"/run/nas-application-api", "/run/podman", "/run/libvirt", "/run/postgresql", "/run/systemd",
		"/run/grafana", "/run/nas-control/activate", "/run/authentik-server", "/run/tailscale",
	}
}

/*@
ghost
requires acc(registered, _)
decreases
pure func RegisterSpec(registered []string, canonical string) RegisterFault {
	return ContainsSpec(registered, canonical) ? RegisterConflict : RegisterOK
}

// RegistryInv: a site holds each path once.
ghost
decreases
pure func RegistryInv(paths seq[string]) bool {
	return (forall i, j int :: { paths[i], paths[j] } 0 <= i && i < j && j < len(paths) ==> paths[i] != paths[j])
}
@*/

// Register decides whether a canonical route may join the routes already on
// its site: the same path twice conflicts. A path below another one is fine,
// because Caddy gets the longer path first.
//
// @ requires acc(registered, 1/2)
// @ ensures acc(registered, 1/2)
// @ ensures res == RegisterSpec(registered, canonical)
// @ ensures res == RegisterOK && RegistryInv(seq(registered)) ==> RegistryInv(seq(registered) ++ seq[string]{canonical})
// @ decreases
func Register(registered []string, canonical string) (res RegisterFault) {
	if Contains(registered, canonical) {
		return RegisterConflict
	}
	return RegisterOK
}

// AuthFault is the first reason a route's authentication is refused.
type AuthFault int

const (
	AuthOK AuthFault = iota
	AuthMode
	AuthUndeclared
	AuthCapability
)

/*@
ghost
requires acc(listed, _)
decreases
pure func AuthSpec(mode string, named bool, capability string, listed []string) AuthFault {
	return !routerule.ModeSpec(mode) ? AuthMode :
		mode == "identity" ?
		(!(capability == AccessCapability || ContainsSpec(listed, capability)) ? AuthUndeclared : AuthOK) :
		named ? AuthCapability : AuthOK
}
@*/

// RouteAuth decides how a route's capability relates to its authentication:
// the mode is one of the three routerule admits, so no route is left
// unauthenticated by accident, an identity route must name a capability its service declares, and no other
// route may name one.
//
// @ requires acc(listed, 1/2)
// @ ensures acc(listed, 1/2)
// @ ensures res == AuthSpec(mode, named, capability, listed)
// @ ensures res == AuthOK ==> routerule.ModeSpec(mode)
// @ ensures res == AuthOK && mode == "identity" ==> capability == AccessCapability || ContainsSpec(listed, capability)
// @ ensures res == AuthOK && mode != "identity" ==> !named
// @ decreases
func RouteAuth(mode string, named bool, capability string, listed []string) (res AuthFault) {
	if _, ok := routerule.ParseAuth(mode); !ok {
		return AuthMode
	}
	if mode == "identity" {
		if !Declared(listed, capability) {
			return AuthUndeclared
		}
		return AuthOK
	}
	if named {
		return AuthCapability
	}
	return AuthOK
}
