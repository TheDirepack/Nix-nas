package nassetup

import "errors"

// The validated identifier types below have unexported fields; the New
// constructors are the only way to build a non-zero value. Their checks are
// pure, bounded loops over bytes so they can be verified independently of
// the orchestration code.

var (
	errUsername = errors.New("invalid user identifier")
	errGroup    = errors.New("invalid group name")
	errPool     = errors.New("invalid ZFS pool name")
	errDataset  = errors.New("invalid ZFS dataset name")
	errDigest   = errors.New("invalid plan digest")
)

func isAlnum(c byte) bool {
	return ('0' <= c && c <= '9') || ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z')
}

// Username names an Authentik/Linux account.
type Username struct{ s string }

// NewUsername accepts 1-64 characters of [A-Za-z0-9_.-] starting alphanumeric.
func NewUsername(s string) (Username, error) {
	if len(s) == 0 || len(s) > 64 || !isAlnum(s[0]) {
		return Username{}, errUsername
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; !isAlnum(c) && c != '_' && c != '.' && c != '-' {
			return Username{}, errUsername
		}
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

// NewGroup accepts 1-256 printable ASCII characters without spaces.
func NewGroup(s string) (Group, error) {
	if len(s) == 0 || len(s) > 256 {
		return Group{}, errGroup
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= ' ' || s[i] >= 127 {
			return Group{}, errGroup
		}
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

func isNameByte(c byte) bool { return isAlnum(c) || c == '_' || c == '.' || c == ':' || c == '-' }

// PoolName names a ZFS pool.
type PoolName struct{ s string }

// NewPoolName accepts a letter followed by up to 127 of [A-Za-z0-9_.:-].
func NewPoolName(s string) (PoolName, error) {
	if len(s) == 0 || len(s) > 128 || !isAlnum(s[0]) || ('0' <= s[0] && s[0] <= '9') {
		return PoolName{}, errPool
	}
	for i := 0; i < len(s); i++ {
		if !isNameByte(s[i]) {
			return PoolName{}, errPool
		}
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
// a non-empty [A-Za-z0-9_.:-] string.
func NewDatasetName(s string, pool PoolName) (DatasetName, error) {
	prefix := pool.s + "/"
	if pool.s == "" || len(s) <= len(prefix) || len(s) > 255 || s[:len(prefix)] != prefix {
		return DatasetName{}, errDataset
	}
	component := 0
	for i := len(prefix); i < len(s); i++ {
		switch {
		case s[i] == '/':
			if component == 0 {
				return DatasetName{}, errDataset
			}
			component = 0
		case isNameByte(s[i]):
			component++
		default:
			return DatasetName{}, errDataset
		}
	}
	if component == 0 {
		return DatasetName{}, errDataset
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
		return errDataset
	}
	pool, err := NewPoolName(string(text[:slash]))
	if err != nil {
		return errDataset
	}
	value, err := NewDatasetName(string(text), pool)
	*d = value
	return err
}

// PlanDigest is the SHA-256 digest of a normalized plan: 64 lowercase hex digits.
type PlanDigest struct{ s string }

// NewPlanDigest validates the digest form.
func NewPlanDigest(s string) (PlanDigest, error) {
	if len(s) != 64 {
		return PlanDigest{}, errDigest
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; !('0' <= c && c <= '9') && !('a' <= c && c <= 'f') {
			return PlanDigest{}, errDigest
		}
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
