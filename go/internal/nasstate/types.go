package nasstate

import (
	"fmt"
	"strconv"

	"github.com/TheDirepack/Nix-nas/go/internal/inputrule"
	"github.com/TheDirepack/Nix-nas/go/internal/routerule"
	"github.com/TheDirepack/Nix-nas/go/internal/staterule"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

// The types below carry validated values: each is constructed only by a
// function (or by decoding JSON, which calls it), so a value of the type is
// known to satisfy its format.

// Digest is a lowercase hex SHA-256 value.
type Digest struct{ hex string }

func NewDigest(text string) (Digest, error) {
	if !inputrule.Exact(text, inputrule.LowerHex, 64) {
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

// Signature is the lowercase hex HMAC of a manifest body. It proves that the
// maker had the shared key, not who the maker was.
type Signature struct{ hex string }

func NewSignature(text string) (Signature, error) {
	if !inputrule.Exact(text, inputrule.LowerHex, 64) {
		return Signature{}, stateErrorf("State bundle authentication metadata is invalid")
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
	if !inputrule.Exact(text, inputrule.LowerHex, 32) {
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
	if !inputrule.Exact(text, inputrule.LowerHex, 24) {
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
	if !routerule.ValidID(text) {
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

// UnitName is a systemd unit name that cannot be mistaken for an option.
type UnitName struct{ unit syspath.Unit }

func NewUnitName(text string) (UnitName, error) {
	unit, err := syspath.NewUnit(text)
	if err != nil {
		return UnitName{}, stateErrorf("invalid unit name %q", text)
	}
	return UnitName{unit}, nil
}
func (u UnitName) String() string               { return u.unit.String() }
func (u UnitName) MarshalText() ([]byte, error) { return []byte(u.unit.String()), nil }
func (u *UnitName) UnmarshalText(text []byte) (err error) {
	*u, err = NewUnitName(string(text))
	return err
}

// MemberName is a clean relative archive path (staterule.ValidMemberName).
type MemberName struct{ path string }

func NewMemberName(text string) (MemberName, error) {
	if len(text) > staterule.MaxMemberNameBytes {
		return MemberName{}, stateErrorf("Unsafe bundle path: member name is too long")
	}
	if !staterule.ValidMemberName(text) {
		return MemberName{}, stateErrorf("Unsafe bundle path: %q", text)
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

// Kind is what an authority consists of. Databases are not state authorities:
// the backup jobs dump them.
type Kind string

const KindPath Kind = "path"

func (k *Kind) UnmarshalText(text []byte) error {
	if Kind(text) == KindPath {
		*k = KindPath
		return nil
	}
	return stateErrorf("invalid authority kind %q", text)
}

// Strategy selects how an authority is restored.
type Strategy string

const (
	StrategyPathPolicy Strategy = "path-policy"
	// StrategyAppendOnly adds what the bundle has more, and removes nothing.
	StrategyAppendOnly Strategy = "append-only"
)

func (s *Strategy) UnmarshalText(text []byte) error {
	if value := Strategy(text); value == StrategyPathPolicy || value == StrategyAppendOnly {
		*s = value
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
