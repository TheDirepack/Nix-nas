package nassetup

import "github.com/TheDirepack/Nix-nas/go/internal/setuprule"

// The identifier types below have unexported fields; the New constructors are
// the only way to build a non-zero value. Package setuprule verifies the checks.

// Username names an Authentik account.
type Username struct{ s string }

// NewUsername accepts 1-64 characters of [A-Za-z0-9_.-] starting with a letter.
func NewUsername(s string) (Username, error) {
	if !setuprule.ValidUsername(s) {
		return Username{}, setuprule.ErrUsername
	}
	return Username{s}, nil
}

// String returns the name.
func (u Username) String() string { return u.s }

// MarshalText encodes the name.
func (u Username) MarshalText() ([]byte, error) { return []byte(u.s), nil }

// UnmarshalText validates while decoding.
func (u *Username) UnmarshalText(text []byte) error {
	value, err := NewUsername(string(text))
	*u = value
	return err
}

// Group names an identity role group.
type Group struct{ s string }

// NewGroup accepts 1-256 characters of [A-Za-z0-9_.-] starting with a letter.
func NewGroup(s string) (Group, error) {
	if !setuprule.ValidGroup(s) {
		return Group{}, setuprule.ErrGroup
	}
	return Group{s}, nil
}

// String returns the name.
func (g Group) String() string { return g.s }

// MarshalText encodes the name.
func (g Group) MarshalText() ([]byte, error) { return []byte(g.s), nil }

// UnmarshalText validates while decoding.
func (g *Group) UnmarshalText(text []byte) error {
	value, err := NewGroup(string(text))
	*g = value
	return err
}

// PoolName names a ZFS pool.
type PoolName struct{ s string }

// NewPoolName accepts a letter followed by up to 127 of [A-Za-z0-9_.:-], except
// the names zpool reserves.
func NewPoolName(s string) (PoolName, error) {
	if !setuprule.ValidPool(s) {
		return PoolName{}, setuprule.ErrPool
	}
	return PoolName{s}, nil
}

// String returns the name.
func (p PoolName) String() string { return p.s }

// MarshalText encodes the name.
func (p PoolName) MarshalText() ([]byte, error) { return []byte(p.s), nil }

// UnmarshalText validates while decoding.
func (p *PoolName) UnmarshalText(text []byte) error {
	value, err := NewPoolName(string(text))
	*p = value
	return err
}

// DatasetName names a ZFS dataset inside a pool.
type DatasetName struct{ s string }

// NewDatasetName requires pool/component[/component...] with every component
// a non-empty [A-Za-z0-9_.:-] string other than "." and "..".
func NewDatasetName(s string, pool PoolName) (DatasetName, error) {
	if !setuprule.ValidDataset(s, pool.s) {
		return DatasetName{}, setuprule.ErrDataset
	}
	return DatasetName{s}, nil
}

// String returns the name.
func (d DatasetName) String() string { return d.s }

// MarshalText encodes the name.
func (d DatasetName) MarshalText() ([]byte, error) { return []byte(d.s), nil }

// UnmarshalText decodes without pool context; the dataset is re-validated by
// the configuration that owns the pool.
func (d *DatasetName) UnmarshalText(text []byte) error {
	slash := -1
	for i := 0; i < len(text); i++ {
		if text[i] == '/' {
			slash = i
			break
		}
	}
	if slash <= 0 {
		return setuprule.ErrDataset
	}
	pool, err := NewPoolName(string(text[:slash]))
	if err != nil {
		return setuprule.ErrDataset
	}
	value, err := NewDatasetName(string(text), pool)
	*d = value
	return err
}

// PlanDigest is the SHA-256 digest of a normalized plan: 64 lowercase hex digits.
type PlanDigest struct{ s string }

// NewPlanDigest validates the digest form.
func NewPlanDigest(s string) (PlanDigest, error) {
	if !setuprule.ValidDigest(s) {
		return PlanDigest{}, setuprule.ErrDigest
	}
	return PlanDigest{s}, nil
}

// String returns the digest.
func (d PlanDigest) String() string { return d.s }

// MarshalText encodes the digest.
func (d PlanDigest) MarshalText() ([]byte, error) { return []byte(d.s), nil }

// UnmarshalText validates while decoding.
func (d *PlanDigest) UnmarshalText(text []byte) error {
	value, err := NewPlanDigest(string(text))
	*d = value
	return err
}

// Equal compares two digests.
func (d PlanDigest) Equal(o PlanDigest) bool { return d.s == o.s }
