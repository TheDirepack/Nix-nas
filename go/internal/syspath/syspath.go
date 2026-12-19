// +gobra

// @ dup pkgInvariant ErrNotAbsolute != nil && ErrUnsafePath != nil && ErrUnclean != nil

// Package syspath holds validated, non-secret identifiers that may appear in
// argv: absolute paths, path components, systemd unit names and account
// names. Each type has unexported fields and a smart constructor. Invalid
// input is refused, never repaired.
package syspath

import (
	"errors"
	"fmt"
	"strings"
)

// Abs is a lexically clean absolute path without control characters.
type Abs struct{ p string }

// ErrNotAbsolute and friends classify rejected paths.
var (
	ErrNotAbsolute = errors.New("path must be absolute")
	ErrUnsafePath  = errors.New("path contains a control character")
	ErrUnclean     = errors.New("path must not contain empty, . or .. components")
)

// ErrorsNonNil exposes the package invariant to importers.
//
// @ ghost
// @ ensures ErrNotAbsolute != nil && ErrUnsafePath != nil && ErrUnclean != nil
// @ decreases
// @ func ErrorsNonNil() {
// @ 	openDupPkgInv
// @ }

/*@
// ControlSpec holds for C0 control characters and DEL.
ghost
decreases
pure func ControlSpec(c byte) bool { return c < 0x20 || c == 0x7f }

// ComponentSpec holds when a nonempty component other than "." and ".."
// starts at i.
ghost
decreases
pure func ComponentSpec(s string, i int) bool {
	return 0 <= i && i < len(s) && s[i] != '/' &&
		(s[i] == '.' ==> i+1 < len(s) && s[i+1] != '/' && (s[i+1] == '.' ==> i+2 < len(s) && s[i+2] != '/'))
}

// ComponentsSpec holds when every slash of s starts a component.
ghost
decreases
pure func ComponentsSpec(s string) bool {
	return forall i int :: { s[i] } 0 <= i && i < len(s) && s[i] == '/' ==> ComponentSpec(s, i+1)
}

ghost
decreases
pure func PrintableSpec(s string) bool {
	return forall i int :: { s[i] } 0 <= i && i < len(s) ==> !ControlSpec(s[i])
}

// CleanSpec is the invariant of every constructed Abs.
ghost
opaque
decreases
pure func CleanSpec(s string) bool {
	return 0 < len(s) && s[0] == '/' && PrintableSpec(s) && (len(s) == 1 || ComponentsSpec(s))
}

// The next three lemmas state what the Go specification says about the bytes
// of a slice, a concatenation and a literal. Gobra only knows their lengths.

ghost
trusted
requires 0 <= lo && lo <= hi && hi <= len(s)
ensures forall i int :: { s[lo:hi][i] } 0 <= i && i < hi-lo ==> s[lo:hi][i] == s[lo+i]
decreases
func sliceBytes(s string, lo, hi int)

ghost
trusted
ensures forall i int :: { (a+b)[i] } 0 <= i && i < len(a) ==> (a+b)[i] == a[i]
ensures forall i int :: { (a+b)[i] } len(a) <= i && i < len(a)+len(b) ==> (a+b)[i] == b[i-len(a)]
decreases
func concatBytes(a, b string)

ghost
trusted
ensures "/"[0] == '/'
decreases
func slashByte()
@*/

// @ ensures res == ControlSpec(c)
// @ decreases
func isControl(c byte) (res bool) { return c < 0x20 || c == 0x7f }

// @ ensures res == PrintableSpec(s)
// @ decreases
func printable(s string) (res bool) {
	// @ invariant 0 <= i && i <= len(s)
	// @ invariant forall j int :: { s[j] } 0 <= j && j < i ==> !ControlSpec(s[j])
	// @ decreases len(s) - i
	for i := 0; i < len(s); i++ {
		if isControl(s[i]) {
			return false
		}
	}
	return true
}

// StartsComponent reports whether a nonempty component other than "." and
// ".." starts at i.
//
// @ ensures res == ComponentSpec(s, i)
// @ decreases
func StartsComponent(s string, i int) (res bool) {
	if i < 0 || i >= len(s) || s[i] == '/' {
		return false
	}
	if s[i] != '.' {
		return true
	}
	if i+1 >= len(s) || s[i+1] == '/' {
		return false
	}
	return s[i+1] != '.' || (i+2 < len(s) && s[i+2] != '/')
}

// @ ensures res == ComponentsSpec(s)
// @ decreases
func cleanComponents(s string) (res bool) {
	// @ invariant 0 <= i && i <= len(s)
	// @ invariant forall j int :: { s[j] } 0 <= j && j < i && s[j] == '/' ==> ComponentSpec(s, j+1)
	// @ decreases len(s) - i
	for i := 0; i < len(s); i++ {
		if s[i] == '/' && !StartsComponent(s, i+1) {
			return false
		}
	}
	return true
}

// NewAbs accepts only a path that is already clean.
//
// @ ensures err == nil ==> res.String() == s && res.IsClean()
// @ ensures (err == nil) == CleanSpec(s)
// @ decreases
func NewAbs(s string) (res Abs, err error) {
	// @ openDupPkgInv
	// @ ghost clean := reveal CleanSpec(s)
	if len(s) == 0 || s[0] != '/' {
		return Abs{}, ErrNotAbsolute
	}
	if !printable(s) {
		return Abs{}, ErrUnsafePath
	}
	if len(s) > 1 && !cleanComponents(s) {
		return Abs{}, ErrUnclean
	}
	return Abs{p: s}, nil
}

// refuse stops the program on an invalid constant.
//
// @ trusted
// @ ensures false
// @ decreases _
func refuse(err error) { panic(err) }

// MustAbs is for literals only; tests/test_go_tooling.py enforces that for
// every Must constructor.
//
// @ ensures res.String() == s && res.IsClean()
// @ decreases
func MustAbs(s string) (res Abs) {
	a, err := NewAbs(s)
	if err != nil {
		refuse(err)
	}
	return a
}

// String returns the absolute path.
//
// @ pure
// @ decreases
func (a Abs) String() string { return a.p }

// ArgString returns the path as a single command argument.
//
// @ ghost
// @ pure
// @ decreases
// @ func (a Abs) ArgValid() bool { return true }

// @ ghost
// @ pure
// @ decreases
// @ func (a Abs) ArgValue() string { return a.String() }

// ArgString renders the argument for a child process.
//
// @ ensures res == a.String() && res == a.ArgValue()
// @ decreases
func (a Abs) ArgString() (res string) { return a.p }

// IsClean is the invariant of every constructed Abs.
//
// @ ghost
// @ pure
// @ decreases
// @ func (a Abs) IsClean() bool { return CleanSpec(a.String()) }

// ZeroOrClean holds for every Abs another package can hold.
//
// @ ghost
// @ pure
// @ decreases
// @ func (a Abs) ZeroOrClean() bool { return a.IsZero() || a.IsClean() }

// IsZero reports the zero value, which no constructor returns.
//
// @ pure
// @ decreases
func (a Abs) IsZero() bool { return a.p == "" }

// IsRoot reports "/", the only clean path of one byte.
//
// @ pure
// @ decreases
func (a Abs) IsRoot() bool { return len(a.p) == 1 }

// lastSlash is the index of the last slash, which a clean path always has.
//
// @ requires CleanSpec(s)
// @ ensures 0 <= res && res < len(s) && s[res] == '/'
// @ ensures forall i int :: { s[i] } res < i && i < len(s) ==> s[i] != '/'
// @ decreases
func lastSlash(s string) (res int) {
	// @ assert reveal CleanSpec(s)
	res = len(s) - 1
	// @ invariant 0 <= res && res < len(s)
	// @ invariant forall i int :: { s[i] } res < i && i < len(s) ==> s[i] != '/'
	// @ decreases res
	for res > 0 && s[res] != '/' {
		res--
	}
	return res
}

/*@
// parentEnd is the index of the slash before the final component of a path
// whose parent is d.
ghost
decreases
pure func parentEnd(d string) int { return len(d) == 1 ? 0 : len(d) }

// ParentSpec holds when d is everything before the last slash of s, or "/"
// when that slash leads the path, and a nonempty final component follows.
ghost
decreases
pure func ParentSpec(s, d string) bool {
	return 0 < len(d) && len(d) <= len(s) && parentEnd(d)+1 < len(s) && s[parentEnd(d)] == '/' &&
		(forall i int :: { s[i] } 0 <= i && i < len(d) ==> s[i] == d[i]) &&
		forall i int :: { s[i] } parentEnd(d) < i && i < len(s) ==> s[i] != '/'
}

// FinalSpec holds when b is the bytes of s after its last slash: b is a
// suffix of s, a slash precedes it, and b holds no slash.
ghost
decreases
pure func FinalSpec(s, b string) bool {
	return len(b) < len(s) && s[len(s)-len(b)-1] == '/' &&
		(forall i int :: { b[i] } 0 <= i && i < len(b) ==> b[i] == s[len(s)-len(b)+i] && b[i] != '/')
}
@*/

// DirBaseSpec states that a non-root path is its parent, a slash and its
// final component.
//
// @ ghost
// @ requires ParentSpec(s, d) && FinalSpec(s, b)
// @ ensures len(s) == parentEnd(d) + 1 + len(b)
// @ ensures forall i int :: { b[i] } 0 <= i && i < len(b) ==> s[parentEnd(d)+1+i] == b[i]
// @ decreases
// @ func DirBaseSpec(s, d, b string) {
// @ 	k := parentEnd(d)
// @ 	j := len(s) - len(b) - 1
// @ 	if j < k {
// @ 		assert b[k-j-1] == s[k]
// @ 	}
// @ }

// Dir is the lexical parent; the parent of the root is the root.
//
// @ requires a.IsClean()
// @ ensures res.IsClean()
// @ ensures a.IsRoot() ==> res.IsRoot()
// @ ensures !a.IsRoot() ==> ParentSpec(a.String(), res.String())
// @ decreases
func (a Abs) Dir() (res Abs) {
	// @ assert reveal CleanSpec(a.p)
	n := lastSlash(a.p)
	parent := "/"
	// @ slashByte()
	if n > 0 {
		parent = a.p[:n]
		// @ sliceBytes(a.p, 0, n)
		// @ assert forall i int :: { parent[i] } 0 <= i && i < n ==> parent[i] == a.p[i]
		// @ assert forall i int :: { parent[i] } 0 <= i && i < n && parent[i] == '/' ==> ComponentSpec(a.p, i+1) && ComponentSpec(parent, i+1)
	}
	// @ assert reveal CleanSpec(parent)
	return Abs{p: parent}
}

// Base is the final component, or nothing for the root.
//
// @ requires a.IsClean()
// @ ensures !a.IsRoot() ==> NameSpec(res) && FinalSpec(a.String(), res)
// @ decreases
func (a Abs) Base() (res string) {
	// @ assert reveal CleanSpec(a.p)
	n := lastSlash(a.p)
	res = a.p[n+1:]
	// @ sliceBytes(a.p, n+1, len(a.p))
	// @ assert a.p[n] == '/' && (!a.IsRoot() ==> ComponentSpec(a.p, n+1))
	// @ assert !a.IsRoot() ==> reveal NameSpec(res)
	return res
}

// Join appends one validated component.
//
// @ requires a.IsClean() && n.IsValid()
// @ ensures res.IsClean() && !res.IsRoot()
// @ ensures a.IsRoot() ==> res.String() == "/" + n.String()
// @ ensures !a.IsRoot() ==> res.String() == a.String() + "/" + n.String()
// @ decreases
func (a Abs) Join(n Name) (res Abs) {
	// @ assert reveal CleanSpec(a.p) && reveal NameSpec(n.s)
	dir := "/"
	// @ slashByte()
	if len(a.p) > 1 {
		dir = a.p + "/"
		// @ concatBytes(a.p, "/")
	}
	joined := dir + n.s
	// @ concatBytes(dir, n.s)
	// @ assert reveal CleanSpec(joined)
	return Abs{p: joined}
}

// prefixFrom compares s and p byte by byte from i. It stands in for
// strings.HasPrefix, whose stub says nothing about bytes.
//
// @ pure
// @ requires 0 <= i && len(p) <= len(s)
// @ decreases len(p) - i
func prefixFrom(s, p string, i int) bool {
	return i >= len(p) || (s[i] == p[i] && prefixFrom(s, p, i+1))
}

// descends reports whether p names a proper ancestor of s: a byte prefix that
// ends at a component boundary.
//
// @ pure
// @ decreases
func descends(s, p string) bool {
	return len(p) < len(s) && s[len(p)] == '/' && prefixFrom(s, p, 0)
}

/*@
// AncestorSpec holds when p names a proper ancestor of s: p is a byte prefix
// of s that ends at a component boundary.
ghost
decreases
pure func AncestorSpec(p, s string) bool {
	return len(p) < len(s) && s[len(p)] == '/' && forall i int :: { s[i] } 0 <= i && i < len(p) ==> s[i] == p[i]
}

ghost
requires 0 <= i && len(p) <= len(s)
ensures prefixFrom(s, p, i) == forall j int :: { s[j] } i <= j && j < len(p) ==> s[j] == p[j]
decreases len(p) - i
func prefixFromSpec(s, p string, i int) {
	if i < len(p) {
		prefixFromSpec(s, p, i+1)
	}
}
@*/

// Overlaps reports equality or ancestry in either direction.
//
// @ pure
// @ opaque
// @ ensures a == b ==> res
// @ ensures a.IsRoot() || b.IsRoot() ==> res
// @ decreases
func (a Abs) Overlaps(b Abs) (res bool) {
	return a.p == b.p || descends(a.p, b.p) || descends(b.p, a.p) || a.IsRoot() || b.IsRoot()
}

// OverlapsExact states Overlaps as an exact characterisation: equality,
// either side the root, or ancestry in either direction.
//
// @ ghost
// @ ensures a.Overlaps(b) == (a.p == b.p || a.IsRoot() || b.IsRoot() || AncestorSpec(b.p, a.p) || AncestorSpec(a.p, b.p))
// @ decreases
// @ func OverlapsExact(a, b Abs) {
// @ 	reveal a.Overlaps(b)
// @ 	if len(b.p) < len(a.p) { prefixFromSpec(a.p, b.p, 0) }
// @ 	if len(a.p) < len(b.p) { prefixFromSpec(b.p, a.p, 0) }
// @ }

// OverlapsSymmetric is the symmetry lemma of Overlaps.
//
// @ ghost
// @ ensures a.Overlaps(b) == b.Overlaps(a)
// @ decreases
// @ func OverlapsSymmetric(a, b Abs) {
// @ 	OverlapsExact(a, b)
// @ 	OverlapsExact(b, a)
// @ }

// Name is a single path component.
type Name struct{ s string }

/*@
// NameSpec holds for one printable path component.
ghost
opaque
decreases
pure func NameSpec(s string) bool {
	return ComponentSpec(s, 0) && forall i int :: { s[i] } 0 <= i && i < len(s) ==> s[i] != '/' && !ControlSpec(s[i])
}

// IsValid is the invariant of every constructed Name.
ghost
decreases
pure func (n Name) IsValid() bool { return NameSpec(n.String()) }
@*/

// NewName rejects separators, dot entries and control characters.
//
// @ ensures err == nil ==> res.String() == s && res.IsValid()
// @ ensures (err == nil) == NameSpec(s)
// @ decreases
func NewName(s string) (res Name, err error) {
	// @ ghost valid := reveal NameSpec(s)
	ok := StartsComponent(s, 0)
	// @ invariant 0 <= i && i <= len(s)
	// @ invariant ok ==> ComponentSpec(s, 0) && forall j int :: { s[j] } 0 <= j && j < i ==> s[j] != '/' && !ControlSpec(s[j])
	// @ invariant !ok ==> !valid
	// @ decreases len(s) - i
	for i := 0; i < len(s); i++ {
		if s[i] == '/' || isControl(s[i]) {
			ok = false
		}
	}
	if !ok {
		return Name{}, fmt.Errorf("invalid path component %q", s)
	}
	return Name{s: s}, nil
}

// MustName is for literals only.
//
// @ ensures res.String() == s && res.IsValid()
// @ decreases
func MustName(s string) (res Name) {
	n, err := NewName(s)
	if err != nil {
		refuse(err)
	}
	return n
}

// Component is the component that starts at start, and the index after it.
//
// @ requires a.IsClean() && 0 < start && start < len(a.String()) && a.String()[start-1] == '/'
// @ ensures res.IsValid() && start < next && next <= len(a.String())
// @ ensures next < len(a.String()) ==> a.String()[next] == '/'
// @ decreases
func (a Abs) Component(start int) (res Name, next int) {
	next = start
	// @ assert reveal CleanSpec(a.p) && ComponentSpec(a.p, start)
	// @ invariant start <= next && next <= len(a.p)
	// @ invariant forall i int :: { a.p[i] } start <= i && i < next ==> a.p[i] != '/'
	// @ decreases len(a.p) - next
	for next < len(a.p) && a.p[next] != '/' {
		next++
	}
	name := a.p[start:next]
	// @ sliceBytes(a.p, start, next)
	// @ assert reveal NameSpec(name)
	return Name{s: name}, next
}

// String returns the validated path component.
//
// @ pure
// @ decreases
func (n Name) String() string { return n.s }

// maxUnitLength is systemd's UNIT_NAME_MAX without the terminator.
const maxUnitLength = 255

// Unit is a systemd unit name that cannot be mistaken for an option.
type Unit struct{ s string }

/*@
ghost
decreases
pure func unitByteSpec(c byte) bool {
	return ('0' <= c && c <= '9') || ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z') ||
		c == '_' || c == '.' || c == '@' || c == ':' || c == '-'
}

// UnitSpec holds for a name of [A-Za-z0-9_.@:-] that starts with neither a
// dash nor a dot, so it is never an option or a bare suffix.
ghost
opaque
decreases
pure func UnitSpec(s string) bool {
	return 0 < len(s) && len(s) <= maxUnitLength && s[0] != '-' && s[0] != '.' &&
		forall i int :: { s[i] } 0 <= i && i < len(s) ==> unitByteSpec(s[i])
}

// IsValid is the invariant of every constructed Unit.
ghost
decreases
pure func (u Unit) IsValid() bool { return UnitSpec(u.String()) }
@*/

// @ ensures res == unitByteSpec(c)
// @ decreases
func isUnitByte(c byte) (res bool) {
	return ('0' <= c && c <= '9') || ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z') ||
		c == '_' || c == '.' || c == '@' || c == ':' || c == '-'
}

// @ ensures res == UnitSpec(s)
// @ decreases
func validUnitName(s string) (res bool) {
	// @ ghost valid := reveal UnitSpec(s)
	if len(s) == 0 || len(s) > maxUnitLength || s[0] == '-' || s[0] == '.' {
		return false
	}
	// @ invariant 0 <= i && i <= len(s)
	// @ invariant forall j int :: { s[j] } 0 <= j && j < i ==> unitByteSpec(s[j])
	// @ decreases len(s) - i
	for i := 0; i < len(s); i++ {
		if !isUnitByte(s[i]) {
			return false
		}
	}
	return true
}

// @ ensures res == (strings.HasSuffix(s, ".service") || strings.HasSuffix(s, ".socket") || strings.HasSuffix(s, ".timer") || strings.HasSuffix(s, ".path") || strings.HasSuffix(s, ".target") || strings.HasSuffix(s, ".mount"))
// @ decreases
func hasUnitSuffix(s string) (res bool) {
	return strings.HasSuffix(s, ".service") || strings.HasSuffix(s, ".socket") || strings.HasSuffix(s, ".timer") ||
		strings.HasSuffix(s, ".path") || strings.HasSuffix(s, ".target") || strings.HasSuffix(s, ".mount")
}

// NewUnit validates the unit-name alphabet and suffix.
//
// @ ensures err == nil ==> res.String() == s && res.IsValid()
// @ ensures (err == nil) == (UnitSpec(s) && (strings.HasSuffix(s, ".service") || strings.HasSuffix(s, ".socket") || strings.HasSuffix(s, ".timer") || strings.HasSuffix(s, ".path") || strings.HasSuffix(s, ".target") || strings.HasSuffix(s, ".mount")))
// @ decreases
func NewUnit(s string) (res Unit, err error) {
	if !validUnitName(s) || !hasUnitSuffix(s) {
		return Unit{}, fmt.Errorf("invalid systemd unit name: %q", s)
	}
	return Unit{s: s}, nil
}

// MustUnit is for literals only.
//
// @ ensures res.String() == s && res.IsValid()
// @ decreases
func MustUnit(s string) (res Unit) {
	u, err := NewUnit(s)
	if err != nil {
		refuse(err)
	}
	return u
}

// String returns the validated unit name.
//
// @ pure
// @ decreases
func (u Unit) String() string { return u.s }

// ArgString returns the unit name as a single command argument.
//
// @ ghost
// @ pure
// @ decreases
// @ func (u Unit) ArgValid() bool { return true }

// @ ghost
// @ pure
// @ decreases
// @ func (u Unit) ArgValue() string { return u.String() }

// ArgString renders the argument for a child process.
//
// @ ensures res == u.String() && res == u.ArgValue()
// @ decreases
func (u Unit) ArgString() (res string) { return u.s }

// Member is a validated systemd unit name suitable for ConsistsOf member
// lists, including systemd-escaped unit names.
type Member struct{ s string }

// NewMember validates a ConsistsOf member unit name.
//
// @ ensures err == nil ==> res.String() == s && !strings.HasPrefix(s, "-")
// @ decreases
func NewMember(s string) (res Member, err error) {
	if len(s) == 0 || strings.HasPrefix(s, "-") {
		return Member{}, fmt.Errorf("invalid protected member unit: %q", s)
	}
	// @ invariant 0 <= i && i <= len(s)
	// @ decreases len(s) - i
	for i := 0; i < len(s); i++ {
		if !isUnitByte(s[i]) && s[i] != '\\' {
			return Member{}, fmt.Errorf("invalid protected member unit: %q", s)
		}
	}
	return Member{s: s}, nil
}

// String returns the validated unit name.
//
// @ pure
// @ decreases
func (m Member) String() string { return m.s }

// ArgString returns the unit name as a single command argument.
//
// @ ghost
// @ pure
// @ decreases
// @ func (m Member) ArgValid() bool { return true }

// @ ghost
// @ pure
// @ decreases
// @ func (m Member) ArgValue() string { return m.String() }

// ArgString renders the argument for a child process.
//
// @ ensures res == m.String() && res == m.ArgValue()
// @ decreases
func (m Member) ArgString() (res string) { return m.s }

// Target is a Unit whose suffix is .target.
type Target struct{ u Unit }

// NewTarget validates a .target unit.
//
// @ ensures err == nil ==> res.String() == s && UnitSpec(s) && strings.HasSuffix(s, ".target")
// @ decreases
func NewTarget(s string) (res Target, err error) {
	u, err := NewUnit(s)
	if err != nil || !strings.HasSuffix(s, ".target") {
		return Target{}, fmt.Errorf("invalid protected target name: %q", s)
	}
	return Target{u: u}, nil
}

// String returns the validated target name.
//
// @ pure
// @ decreases
func (t Target) String() string { return t.u.s }

// ArgString returns the target name as a single command argument.
//
// @ ghost
// @ pure
// @ decreases
// @ func (t Target) ArgValid() bool { return true }

// @ ghost
// @ pure
// @ decreases
// @ func (t Target) ArgValue() string { return t.String() }

// ArgString renders the argument for a child process.
//
// @ ensures res == t.String() && res == t.ArgValue()
// @ decreases
func (t Target) ArgString() (res string) { return t.u.s }

// Unit widens a target.
//
// @ ensures res.String() == t.String()
// @ decreases
func (t Target) Unit() (res Unit) { return t.u }

// maxAccountLength is the longest name useradd accepts.
const maxAccountLength = 32

// Account is a POSIX user or group name.
type Account struct{ s string }

/*@
ghost
decreases
pure func lowerSpec(c byte) bool { return ('a' <= c && c <= 'z') || c == '_' }

// AccountSpec holds for [a-z_][a-z0-9_-]{0,31}. Such a name is never an
// option, a numeric ID, or a chown "owner.group" pair.
ghost
opaque
decreases
pure func AccountSpec(s string) bool {
	return 0 < len(s) && len(s) <= maxAccountLength && lowerSpec(s[0]) &&
		forall i int :: { s[i] } 0 <= i && i < len(s) ==> lowerSpec(s[i]) || ('0' <= s[i] && s[i] <= '9') || s[i] == '-'
}

// IsValid is the invariant of every constructed Account.
ghost
decreases
pure func (a Account) IsValid() bool { return AccountSpec(a.String()) }
@*/

// @ ensures res == lowerSpec(c)
// @ decreases
func isLower(c byte) (res bool) { return ('a' <= c && c <= 'z') || c == '_' }

// @ ensures res == AccountSpec(s)
// @ decreases
func validAccountName(s string) (res bool) {
	// @ ghost valid := reveal AccountSpec(s)
	if len(s) == 0 || len(s) > maxAccountLength || !isLower(s[0]) {
		return false
	}
	// @ invariant 0 <= i && i <= len(s)
	// @ invariant forall j int :: { s[j] } 0 <= j && j < i ==> lowerSpec(s[j]) || ('0' <= s[j] && s[j] <= '9') || s[j] == '-'
	// @ decreases len(s) - i
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !isLower(c) && !('0' <= c && c <= '9') && c != '-' {
			return false
		}
	}
	return true
}

// NewAccount validates a conservative POSIX name.
//
// @ ensures err == nil ==> res.String() == s && res.IsValid()
// @ ensures (err == nil) == AccountSpec(s)
// @ decreases
func NewAccount(s string) (res Account, err error) {
	if !validAccountName(s) {
		return Account{}, fmt.Errorf("invalid account name: %q", s)
	}
	return Account{s: s}, nil
}

// MustAccount is for literals only.
//
// @ ensures res.String() == s && res.IsValid()
// @ decreases
func MustAccount(s string) (res Account) {
	a, err := NewAccount(s)
	if err != nil {
		refuse(err)
	}
	return a
}

// String returns the validated account name.
//
// @ pure
// @ decreases
func (a Account) String() string { return a.s }

// ArgString returns the account name as a single command argument.
//
// @ ghost
// @ pure
// @ decreases
// @ func (a Account) ArgValid() bool { return true }

// @ ghost
// @ pure
// @ decreases
// @ func (a Account) ArgValue() string { return a.String() }

// ArgString renders the argument for a child process.
//
// @ ensures res == a.String() && res == a.ArgValue()
// @ decreases
func (a Account) ArgString() (res string) { return a.s }

// Rel is a clean relative path: one or more components joined by single
// slashes, none of them empty, "." or "..", and no control characters.
type Rel struct{ s string }

/*@
// RelSpec holds for a clean relative path, so joining it below a directory
// never names the directory itself or anything outside it.
ghost
opaque
decreases
pure func RelSpec(s string) bool {
	return ComponentSpec(s, 0) && PrintableSpec(s) && ComponentsSpec(s)
}

// IsValid is the invariant of every constructed Rel.
ghost
decreases
pure func (r Rel) IsValid() bool { return RelSpec(r.String()) }
@*/

// NewRel accepts only a path that is already a clean relative path.
//
// @ ensures err == nil ==> res.String() == s && res.IsValid()
// @ ensures (err == nil) == RelSpec(s)
// @ decreases
func NewRel(s string) (res Rel, err error) {
	// @ ghost valid := reveal RelSpec(s)
	if !StartsComponent(s, 0) || !printable(s) || !cleanComponents(s) {
		return Rel{}, fmt.Errorf("unsafe relative path %q", s)
	}
	return Rel{s: s}, nil
}

// String returns the relative path.
//
// @ pure
// @ decreases
func (r Rel) String() string { return r.s }
