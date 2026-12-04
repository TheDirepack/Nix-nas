package nasstate

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// AuthoritySpec is the wire form of one registry entry. Every field must be
// present; unknown fields are rejected.
type AuthoritySpec struct {
	Name            AuthorityName `json:"name"`
	Source          string        `json:"source"`
	Kind            Kind          `json:"kind"`
	Sensitive       bool          `json:"sensitive"`
	Optional        bool          `json:"optional"`
	RestoreStrategy Strategy      `json:"restoreStrategy"`
	Owner           *string       `json:"owner"`
	Group           *string       `json:"group"`
	RootMode        *RootMode     `json:"rootMode"`
}

var authorityKeys = []string{"name", "source", "kind", "sensitive", "optional", "restoreStrategy", "owner", "group", "rootMode"}

// Authority is one code-owned unit of recoverable state. It can only be
// built by NewAuthority, which enforces the per-kind restore policy.
type Authority struct{ spec AuthoritySpec }

func validAccount(text string) bool {
	if text == "" || len(text) > 256 {
		return false
	}
	for index := 0; index < len(text); index++ {
		if c := text[index]; c <= ' ' || c == 127 || c == ':' || c == '/' {
			return false
		}
	}
	return true
}

// NewAuthority validates the cross-field rules of a registry entry.
func NewAuthority(spec AuthoritySpec) (Authority, error) {
	name := spec.Name.String()
	if spec.Name == (AuthorityName{}) {
		return Authority{}, stateErrorf("State authority name is invalid")
	}
	if spec.Source == "" || strings.ContainsRune(spec.Source, 0) {
		return Authority{}, stateErrorf("State authority %s has an invalid source", name)
	}
	switch spec.Kind {
	case KindPath:
		if spec.RestoreStrategy != StrategyPathPolicy {
			return Authority{}, stateErrorf("Path authority %s must use path-policy restore", name)
		}
		if !filepath.IsAbs(spec.Source) || filepath.Clean(spec.Source) != spec.Source {
			return Authority{}, stateErrorf("Path authority %s requires a clean absolute source", name)
		}
		if spec.Owner == nil || !validAccount(*spec.Owner) {
			return Authority{}, stateErrorf("Path authority %s requires an owner", name)
		}
		if spec.Group == nil || !validAccount(*spec.Group) {
			return Authority{}, stateErrorf("Path authority %s requires a group", name)
		}
		if spec.RootMode == nil || *spec.RootMode > 0o777 {
			return Authority{}, stateErrorf("Path authority %s has an invalid root mode", name)
		}
	case KindDatabase:
		if spec.RestoreStrategy != StrategyDatabaseNative || spec.Owner != nil || spec.Group != nil || spec.RootMode != nil {
			return Authority{}, stateErrorf("Database authority %s has invalid restore policy fields", name)
		}
	default:
		return Authority{}, stateErrorf("State authority %s has an invalid kind", name)
	}
	return Authority{spec}, nil
}

func (a Authority) Name() AuthorityName          { return a.spec.Name }
func (a Authority) Source() string               { return a.spec.Source }
func (a Authority) Kind() Kind                   { return a.spec.Kind }
func (a Authority) Sensitive() bool              { return a.spec.Sensitive }
func (a Authority) Optional() bool               { return a.spec.Optional }
func (a Authority) MarshalJSON() ([]byte, error) { return json.Marshal(a.spec) }

func (a Authority) owner() string {
	if a.spec.Owner == nil {
		return ""
	}
	return *a.spec.Owner
}

func (a Authority) group() string {
	if a.spec.Group == nil {
		return ""
	}
	return *a.spec.Group
}

// decodeStrict decodes exactly one JSON value into target, rejecting unknown
// fields and trailing data.
func decodeStrict(raw []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if decoder.More() {
		return fmt.Errorf("trailing data after JSON value")
	}
	return nil
}

// requireKeys checks that raw is an object with exactly the given keys and
// that no key outside nullable is null.
func requireKeys(raw []byte, keys []string, nullable ...string) error {
	var object map[string]json.RawMessage
	if err := json.Unmarshal(raw, &object); err != nil || object == nil {
		return fmt.Errorf("not an object")
	}
	if len(object) != len(keys) {
		return fmt.Errorf("fields do not match")
	}
	for _, key := range keys {
		value, present := object[key]
		if !present {
			return fmt.Errorf("missing field %s", key)
		}
		if string(bytes.TrimSpace(value)) == "null" && !containsString(nullable, key) {
			return fmt.Errorf("field %s is null", key)
		}
	}
	return nil
}

func containsString(items []string, want string) bool {
	for _, item := range items {
		if item == want {
			return true
		}
	}
	return false
}

func (c Config) registrySource() ([]byte, bool, error) {
	if c.RegistryFile != "" {
		raw, err := os.ReadFile(c.RegistryFile)
		if err != nil {
			return nil, false, causedErrorf(err, "Invalid state registry file: %s", c.RegistryFile)
		}
		return raw, true, nil
	}
	if c.RegistryJSON == nil {
		return nil, false, nil
	}
	return []byte(*c.RegistryJSON), true, nil
}

// Authorities decodes and validates the generated state registry once, at
// the boundary.
func (c Config) Authorities() ([]Authority, error) {
	raw, found, err := c.registrySource()
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, stateErrorf("Generated state registry is required; direct integrations must supply an explicit registry")
	}
	var items []json.RawMessage
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil, causedErrorf(err, "Invalid state registry: %v", err)
	}
	result := make([]Authority, 0, len(items))
	seen := map[AuthorityName]bool{}
	for _, item := range items {
		if err := requireKeys(item, authorityKeys, "owner", "group", "rootMode"); err != nil {
			return nil, causedErrorf(err, "Invalid state authority: %v", err)
		}
		var spec AuthoritySpec
		if err := decodeStrict(item, &spec); err != nil {
			return nil, causedErrorf(err, "Invalid state authority: %v", err)
		}
		authority, err := NewAuthority(spec)
		if err != nil {
			return nil, err
		}
		if seen[spec.Name] {
			return nil, stateErrorf("State authority names must be unique")
		}
		seen[spec.Name] = true
		result = append(result, authority)
	}
	return result, nil
}

// RegistryDigest hashes the registry in its canonical encoding.
func RegistryDigest(registry []Authority) (Digest, error) {
	encoded, err := json.Marshal(registry)
	if err != nil {
		return Digest{}, err
	}
	encoded, err = canonicalBundleJSON(encoded, false)
	if err != nil {
		return Digest{}, err
	}
	sum := sha256.Sum256(encoded)
	return NewDigest(hex.EncodeToString(sum[:]))
}
