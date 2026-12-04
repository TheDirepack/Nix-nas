package nasstate

import (
	"fmt"
	"strconv"
	"unicode/utf8"
)

// The types below carry validated values: each is constructed only by a
// function (or by decoding JSON, which calls it), so a value of the type is
// known to satisfy its format.

func isLowerHex(text string, length int) bool {
	if len(text) != length {
		return false
	}
	for index := 0; index < len(text); index++ {
		if c := text[index]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// Digest is a lowercase hex SHA-256 value.
type Digest struct{ hex string }

func NewDigest(text string) (Digest, error) {
	if !isLowerHex(text, 64) {
		return Digest{}, stateErrorf("invalid digest %q", text)
	}
	return Digest{text}, nil
}
func (d Digest) String() string               { return d.hex }
func (d Digest) MarshalText() ([]byte, error) { return []byte(d.hex), nil }
func (d *Digest) UnmarshalText(text []byte) (err error) {
	*d, err = NewDigest(string(text))
	return err
}

// Signature is the lowercase hex HMAC of a manifest body.
type Signature struct{ hex string }

func NewSignature(text string) (Signature, error) {
	if !isLowerHex(text, 64) {
		return Signature{}, stateErrorf("State bundle signature metadata is invalid")
	}
	return Signature{text}, nil
}
func (s Signature) String() string               { return s.hex }
func (s Signature) MarshalText() ([]byte, error) { return []byte(s.hex), nil }
func (s *Signature) UnmarshalText(text []byte) (err error) {
	*s, err = NewSignature(string(text))
	return err
}

// SnapshotEpoch identifies one export (128 random bits).
type SnapshotEpoch struct{ hex string }

func NewSnapshotEpoch(text string) (SnapshotEpoch, error) {
	if !isLowerHex(text, 32) {
		return SnapshotEpoch{}, stateErrorf("State bundle snapshot epoch is invalid")
	}
	return SnapshotEpoch{text}, nil
}
func (e SnapshotEpoch) String() string               { return e.hex }
func (e SnapshotEpoch) MarshalText() ([]byte, error) { return []byte(e.hex), nil }
func (e *SnapshotEpoch) UnmarshalText(text []byte) (err error) {
	*e, err = NewSnapshotEpoch(string(text))
	return err
}

// RestoreID identifies one restore operation (96 random bits).
type RestoreID struct{ hex string }

func NewRestoreID(text string) (RestoreID, error) {
	if !isLowerHex(text, 24) {
		return RestoreID{}, stateErrorf("Invalid restore ID; preserve and inspect the journal manually")
	}
	return RestoreID{text}, nil
}
func (r RestoreID) String() string               { return r.hex }
func (r RestoreID) MarshalText() ([]byte, error) { return []byte(r.hex), nil }
func (r *RestoreID) UnmarshalText(text []byte) (err error) {
	*r, err = NewRestoreID(string(text))
	return err
}

// AuthorityName is the registry key of one authority: [a-z][a-z0-9-]{0,63}.
type AuthorityName struct{ name string }

func NewAuthorityName(text string) (AuthorityName, error) {
	valid := len(text) >= 1 && len(text) <= 64 && text[0] >= 'a' && text[0] <= 'z'
	for index := 1; valid && index < len(text); index++ {
		c := text[index]
		valid = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'
	}
	if !valid {
		return AuthorityName{}, stateErrorf("State authority name is invalid")
	}
	return AuthorityName{text}, nil
}
func (n AuthorityName) String() string               { return n.name }
func (n AuthorityName) MarshalText() ([]byte, error) { return []byte(n.name), nil }
func (n *AuthorityName) UnmarshalText(text []byte) (err error) {
	*n, err = NewAuthorityName(string(text))
	return err
}

// UnitName is a systemd unit name as used on a command line: non-empty, at
// most 256 bytes, no whitespace, control characters or slashes, and not an
// option.
type UnitName struct{ name string }

func NewUnitName(text string) (UnitName, error) {
	valid := len(text) >= 1 && len(text) <= 256 && text[0] != '-'
	for index := 0; valid && index < len(text); index++ {
		c := text[index]
		valid = c > ' ' && c != 127 && c != '/'
	}
	if !valid {
		return UnitName{}, stateErrorf("invalid unit name %q", text)
	}
	return UnitName{text}, nil
}
func (u UnitName) String() string               { return u.name }
func (u UnitName) MarshalText() ([]byte, error) { return []byte(u.name), nil }
func (u *UnitName) UnmarshalText(text []byte) (err error) {
	*u, err = NewUnitName(string(text))
	return err
}

// MemberName is a clean relative archive path: no empty, "." or ".." parts,
// no leading, trailing or doubled slashes, no control characters, valid UTF-8,
// at most 4096 bytes overall and 255 per component.
type MemberName struct{ path string }

func NewMemberName(text string) (MemberName, error) {
	if text == "" {
		return MemberName{}, stateErrorf("Unsafe bundle path: empty name")
	}
	if len(text) > maxMemberNameBytes {
		return MemberName{}, stateErrorf("Unsafe bundle path: member name is too long")
	}
	start := 0
	for index := 0; index <= len(text); index++ {
		if index < len(text) {
			if c := text[index]; c < 32 || c == 127 {
				return MemberName{}, stateErrorf("Unsafe bundle path: control character in member name")
			}
			if text[index] != '/' {
				continue
			}
		}
		part := text[start:index]
		if part == "" || part == "." || part == ".." {
			return MemberName{}, stateErrorf("Unsafe bundle path: %s", text)
		}
		if len(part) > maxComponentBytes {
			return MemberName{}, stateErrorf("Unsafe bundle path: path component is too long")
		}
		start = index + 1
	}
	if !utf8.ValidString(text) {
		return MemberName{}, stateErrorf("Unsafe bundle path: member name is not valid UTF-8")
	}
	return MemberName{text}, nil
}
func (m MemberName) String() string               { return m.path }
func (m MemberName) MarshalText() ([]byte, error) { return []byte(m.path), nil }
func (m *MemberName) UnmarshalText(text []byte) (err error) {
	*m, err = NewMemberName(string(text))
	return err
}

// RootMode is the permission mode written as four octal digits ("0750").
type RootMode uint32

func NewRootMode(text string) (RootMode, error) {
	if len(text) != 4 || text[0] != '0' {
		return 0, stateErrorf("invalid root mode %q", text)
	}
	value, err := strconv.ParseUint(text, 8, 32)
	if err != nil {
		return 0, stateErrorf("invalid root mode %q", text)
	}
	return RootMode(value), nil
}
func (r RootMode) MarshalText() ([]byte, error) { return []byte(fmt.Sprintf("%04o", uint32(r))), nil }
func (r *RootMode) UnmarshalText(text []byte) (err error) {
	*r, err = NewRootMode(string(text))
	return err
}

// Kind distinguishes file-tree authorities from the database.
type Kind string

const (
	KindPath     Kind = "path"
	KindDatabase Kind = "database"
)

func (k *Kind) UnmarshalText(text []byte) error {
	switch Kind(text) {
	case KindPath, KindDatabase:
		*k = Kind(text)
		return nil
	}
	return stateErrorf("invalid authority kind %q", text)
}

// Strategy selects how an authority is restored.
type Strategy string

const (
	StrategyPathPolicy     Strategy = "path-policy"
	StrategyDatabaseNative Strategy = "database-native"
)

func (s *Strategy) UnmarshalText(text []byte) error {
	switch Strategy(text) {
	case StrategyPathPolicy, StrategyDatabaseNative:
		*s = Strategy(text)
		return nil
	}
	return stateErrorf("invalid restore strategy %q", text)
}

// Status is the state of one authority in a bundle. Skipped exists only in
// memory, to freeze network authorities during a restore.
type Status string

const (
	StatusCaptured         Status = "captured"
	StatusOmittedSensitive Status = "omitted-sensitive"
	StatusAbsent           Status = "absent"
	StatusMissingRequired  Status = "missing-required"
	StatusSkipped          Status = "skipped"
)

func (s *Status) UnmarshalText(text []byte) error {
	switch Status(text) {
	case StatusCaptured, StatusOmittedSensitive, StatusAbsent, StatusMissingRequired:
		*s = Status(text)
		return nil
	case StatusSkipped:
		return stateErrorf("invalid authority status %q", text)
	}
	return stateErrorf("invalid authority status %q", text)
}
