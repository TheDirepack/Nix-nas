// +gobra

// @ dup pkgInvariant ErrNotAbsolute != nil && ErrUnsafePath != nil && ErrDotDot != nil

// Package syspath holds validated, non-secret identifiers that may appear in
// argv: absolute paths, path components, systemd unit names and account
// names. Each type has unexported fields and a smart constructor.
package syspath

import (
	"errors"
	"fmt"
	"path"
	"regexp"
	"strings"
)

// Abs is a lexically clean absolute path without NUL or newline.
type Abs struct{ p string }

// ErrNotAbsolute and friends classify rejected paths.
var (
	ErrNotAbsolute = errors.New("path must be absolute")
	ErrUnsafePath  = errors.New("path contains NUL or a line break")
	ErrDotDot      = errors.New("path must not contain .. components")
)

// ErrorsNonNil exposes the package invariant to importers.
//
// @ ghost
// @ ensures ErrNotAbsolute != nil && ErrUnsafePath != nil && ErrDotDot != nil
// @ decreases
// @ func ErrorsNonNil() {
// @ 	openDupPkgInv
// @ }

// NewAbs canonicalizes dot and dot-dot lexically, without following symlinks.
//
// @ ensures err == nil ==> !res.IsZero() && res.IsRooted()
// @ decreases
func NewAbs(s string) (res Abs, err error) {
	// @ openDupPkgInv
	if !strings.HasPrefix(s, "/") {
		return Abs{}, fmt.Errorf("%w: %q", ErrNotAbsolute, s)
	}
	if strings.ContainsAny(s, "\x00\n\r") {
		return Abs{}, ErrUnsafePath
	}
	return Abs{p: path.Clean(s)}, nil
}

// MustAbs is for compile-time constant paths only.
//
// @ trusted
// @ ensures !res.IsZero() && res.IsRooted()
// @ decreases _
func MustAbs(s string) (res Abs) {
	a, err := NewAbs(s)
	if err != nil {
		panic(err)
	}
	return a
}

// NewAbsNoDotDot additionally rejects any ".." component before cleaning,
// the socket-path rule of nas-unlock-api.
//
// @ ensures err == nil ==> !res.IsZero() && res.IsRooted()
// @ ensures err == nil ==> forall j int :: { strings.SplitSpec(s, "/")[j] } 0 <= j && j < len(strings.SplitSpec(s, "/")) ==> strings.SplitSpec(s, "/")[j] != ".."
// @ decreases
func NewAbsNoDotDot(s string) (res Abs, err error) {
	// @ openDupPkgInv
	parts := strings.Split(s, "/")
	// @ invariant len(parts) > 0 ==> 0 <= pi && pi <= len(parts)
	// @ invariant forall j int :: { &parts[j] } 0 <= j && j < len(parts) ==> acc(&parts[j])
	// @ invariant len(parts) == len(strings.SplitSpec(s, "/"))
	// @ invariant forall j int :: { &parts[j] } 0 <= j && j < len(parts) ==> parts[j] == strings.SplitSpec(s, "/")[j]
	// @ invariant len(parts) > 0 ==> forall j int :: { strings.SplitSpec(s, "/")[j] } 0 <= j && j < pi ==> strings.SplitSpec(s, "/")[j] != ".."
	// @ decreases len(parts) - pi
	for _, part := range parts /*@ with pi @*/ {
		if part == ".." {
			return Abs{}, ErrDotDot
		}
	}
	return NewAbs(s)
}

// String returns the normalized absolute path.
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

// IsRooted is the invariant of every constructed Abs: it starts with "/".
//
// @ ghost
// @ pure
// @ decreases
// @ func (a Abs) IsRooted() bool { return strings.HasPrefix(a.p, "/") }

// IsZero reports the zero value, which no constructor returns.
//
// @ pure
// @ decreases
func (a Abs) IsZero() bool { return a.p == "" }

// IsRoot reports "/".
//
// @ pure
// @ decreases
func (a Abs) IsRoot() bool { return a.p == "/" }

// Dir is the lexical parent.
//
// @ ensures !res.IsZero()
// @ ensures a.IsRooted() ==> res.IsRooted()
// @ decreases
func (a Abs) Dir() (res Abs) { return Abs{p: path.Dir(a.p)} }

// Base is the final component.
// @ decreases
func (a Abs) Base() string { return path.Base(a.p) }

// Join appends one validated component.
//
// @ requires !a.IsZero()
// @ ensures !res.IsZero()
// @ ensures a.IsRooted() ==> res.IsRooted()
// @ decreases
func (a Abs) Join(n Name) (res Abs) { return Abs{p: path.Join(a.p, n.s)} }

// Overlaps reports equality or ancestry in either direction.
//
// @ pure
// @ ensures a == b ==> res
// @ ensures a.IsRoot() || b.IsRoot() ==> res
// @ decreases
func (a Abs) Overlaps(b Abs) (res bool) {
	return a.p == b.p || strings.HasPrefix(a.p, b.p+"/") || strings.HasPrefix(b.p, a.p+"/") ||
		a.p == "/" || b.p == "/"
}

// OverlapsSymmetric is the symmetry lemma of Overlaps.
//
// @ ghost
// @ ensures a.Overlaps(b) == b.Overlaps(a)
// @ decreases
// @ func OverlapsSymmetric(a, b Abs) {}

// Name is a single path component.
type Name struct{ s string }

// NewName rejects separators, dot entries and control characters.
//
// @ ensures err == nil ==> res.String() == s
// @ ensures err == nil ==> res.String() != "" && res.String() != "." && res.String() != ".."
// @ ensures err == nil ==> forall i int :: { res.String()[i] } 0 <= i && i < len(res.String()) ==> res.String()[i] != '/' && res.String()[i] != 0 && res.String()[i] != '\n' && res.String()[i] != '\r'
// @ decreases
func NewName(s string) (res Name, err error) {
	if s == "" || s == "." || s == ".." || strings.ContainsAny(s, "/\x00\n\r") {
		return Name{}, fmt.Errorf("invalid path component %q", s)
	}
	return Name{s: s}, nil
}

// MustName is for compile-time constant names only.
//
// @ trusted
// @ ensures res.String() != "" && res.String() != "." && res.String() != ".."
// @ ensures forall i int :: { res.String()[i] } 0 <= i && i < len(res.String()) ==> res.String()[i] != '/' && res.String()[i] != 0 && res.String()[i] != '\n' && res.String()[i] != '\r'
// @ decreases _
func MustName(s string) (res Name) {
	n, err := NewName(s)
	if err != nil {
		panic(err)
	}
	return n
}

// String returns the validated path component.
//
// @ pure
// @ decreases
func (n Name) String() string { return n.s }

var unitPattern = regexp.MustCompile(`^[A-Za-z0-9_.@:-]+\.(service|socket|timer|path|target|mount)$`)

// Unit is a systemd unit name that cannot be mistaken for an option.
type Unit struct{ s string }

// NewUnit validates the unit-name alphabet and suffix.
//
// @ ensures err == nil ==> res.String() == s && !strings.HasPrefix(s, "-")
// @ decreases
func NewUnit(s string) (res Unit, err error) {
	if !unitPattern.MatchString(s) || strings.HasPrefix(s, "-") {
		return Unit{}, fmt.Errorf("invalid systemd unit name: %q", s)
	}
	return Unit{s: s}, nil
}

// MustUnit is for compile-time constant names only.
//
// @ trusted
// @ ensures res.String() == s && !strings.HasPrefix(s, "-")
// @ decreases _
func MustUnit(s string) (res Unit) {
	u, err := NewUnit(s)
	if err != nil {
		panic(err)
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

// memberPattern accepts the alphabet systemd uses for escaped units,
// such as \x2d in escaped paths, and rejects a leading dash.
var memberPattern = regexp.MustCompile(`^[A-Za-z0-9_.@:\\-]+$`)

// Member is a validated systemd unit name suitable for ConsistsOf member
// lists, including systemd-escaped unit names.
type Member struct{ s string }

// NewMember validates a ConsistsOf member unit name.
//
// @ ensures err == nil ==> res.String() == s && !strings.HasPrefix(s, "-")
// @ decreases
func NewMember(s string) (res Member, err error) {
	if !memberPattern.MatchString(s) || strings.HasPrefix(s, "-") {
		return Member{}, fmt.Errorf("invalid protected member unit: %q", s)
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
// @ ensures err == nil ==> res.String() == s && !strings.HasPrefix(s, "-") && strings.HasSuffix(s, ".target")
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

var accountPattern = regexp.MustCompile(`^[a-z_][a-z0-9_.-]{0,31}$`)

// Account is a POSIX user or group name.
type Account struct{ s string }

// NewAccount validates a conservative POSIX name.
// @ decreases
func NewAccount(s string) (Account, error) {
	if !accountPattern.MatchString(s) {
		return Account{}, fmt.Errorf("invalid account name: %q", s)
	}
	return Account{s: s}, nil
}

// MustAccount is for compile-time constant names only.
//
// @ trusted
// @ decreases _
func MustAccount(s string) Account {
	a, err := NewAccount(s)
	if err != nil {
		panic(err)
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
