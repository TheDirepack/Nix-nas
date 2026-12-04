// Package identity implements the Authentik identity model, account-plan
// validation, Syncthing desired state, and the Authentik and Syncthing
// reconcilers.
//
// Untyped input (JSON, environment, files, HTTP) is decoded once, at the
// boundary, into the validated types of this file and records.go. Everything
// past the boundary handles those types; nothing here passes map[string]any.
// This code never writes CopyParty configuration: Authentik owns users,
// credentials, groups, application capability assignments and profile
// attributes, and the reconcilers only touch base identity roles and
// Syncthing objects in the reserved nas- namespace.
package identity

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

// SyncError is an expected configuration or reconciliation failure.
// Ambiguous marks a non-idempotent Authentik mutation that may have been
// applied despite the failure. Status is the upstream HTTP status, if any.
type SyncError struct {
	Msg       string
	Err       error
	Ambiguous bool
	Status    int
}

// Error returns the message.
func (e *SyncError) Error() string { return e.Msg }

// Unwrap returns the underlying cause.
func (e *SyncError) Unwrap() error { return e.Err }

func syncErr(format string, args ...any) error {
	return &SyncError{Msg: fmt.Sprintf(format, args...)}
}

func syncErrFrom(cause error, format string, args ...any) error {
	return &SyncError{Msg: fmt.Sprintf(format, args...), Err: cause}
}

// IsSyncError reports whether err is (or wraps) a *SyncError.
func IsSyncError(err error) bool {
	var target *SyncError
	return errors.As(err, &target)
}

// IsAmbiguous reports whether err marks an uncertain mutation outcome.
func IsAmbiguous(err error) bool {
	var target *SyncError
	return errors.As(err, &target) && target.Ambiguous
}

// HTTPStatus returns the upstream HTTP status carried by err, or 0.
func HTTPStatus(err error) int {
	var target *SyncError
	if errors.As(err, &target) {
		return target.Status
	}
	return 0
}

func hasControl(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

// Username is an Authentik username that is safe for a managed folder ID.
type Username struct{ s string }

var usernamePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$`)

// NewUsername validates s.
func NewUsername(s string) (Username, error) {
	if !usernamePattern.MatchString(s) {
		return Username{}, syncErr("Authentik username %q is not safe for a managed folder ID", s)
	}
	return Username{s: s}, nil
}

// String returns the username.
func (u Username) String() string { return u.s }

// IsBootstrap reports whether u is the Authentik bootstrap account.
func (u Username) IsBootstrap() bool { return u.s == bootstrapAdministrator }

const bootstrapAdministrator = "akadmin"

// GroupName is an Authentik group name: 1 to 256 printable characters.
type GroupName struct{ s string }

// NewGroupName validates s.
func NewGroupName(s string) (GroupName, error) {
	if s == "" || utf8.RuneCountInString(s) > 256 || !utf8.ValidString(s) || hasControl(s) {
		return GroupName{}, syncErr("Invalid Authentik group name %q", s)
	}
	return GroupName{s: s}, nil
}

// String returns the name.
func (g GroupName) String() string { return g.s }

// MarshalText makes GroupName usable as a JSON string and map key.
func (g GroupName) MarshalText() ([]byte, error) { return []byte(g.s), nil }

// UnmarshalText validates while decoding.
func (g *GroupName) UnmarshalText(text []byte) error {
	parsed, err := NewGroupName(string(text))
	if err != nil {
		return err
	}
	*g = parsed
	return nil
}

// GroupSet is a set of group names.
type GroupSet map[GroupName]struct{}

// Has reports membership.
func (s GroupSet) Has(g GroupName) bool { _, ok := s[g]; return ok }

// Sorted returns the names in ascending order.
func (s GroupSet) Sorted() []GroupName {
	out := make([]GroupName, 0, len(s))
	for g := range s {
		out = append(out, g)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].s < out[j].s })
	return out
}

// Strings returns the sorted names as strings (never nil).
func (s GroupSet) Strings() []string {
	sorted := s.Sorted()
	out := make([]string, len(sorted))
	for i, g := range sorted {
		out[i] = g.s
	}
	return out
}

// PK is an Authentik primary key: a JSON integer or a non-empty string.
// Booleans, floats and other types are rejected while decoding.
type PK struct {
	s     string
	n     int64
	isInt bool
}

// NewPKInt wraps an integer key.
func NewPKInt(n int64) PK { return PK{s: fmt.Sprintf("%d", n), n: n, isInt: true} }

// NewPKString validates a string key.
func NewPKString(s string) (PK, error) {
	if s == "" || utf8.RuneCountInString(s) > 128 || !utf8.ValidString(s) || hasControl(s) {
		return PK{}, syncErr("Invalid Authentik primary key %q", s)
	}
	return PK{s: s}, nil
}

// String returns the key as it appears in URL paths.
func (p PK) String() string { return p.s }

// Int returns the key when it is an integer.
func (p PK) Int() (int64, bool) { return p.n, p.isInt }

// IsZero reports whether p was never set.
func (p PK) IsZero() bool { return p.s == "" }

// MarshalJSON keeps the original JSON type.
func (p PK) MarshalJSON() ([]byte, error) {
	if p.isInt {
		return []byte(p.s), nil
	}
	return json.Marshal(p.s)
}

// UnmarshalJSON accepts only integers and strings.
func (p *PK) UnmarshalJSON(data []byte) error {
	data = bytes.TrimSpace(data)
	if len(data) == 0 || string(data) == "null" {
		return errors.New("primary key must not be null")
	}
	if data[0] == '"' {
		var text string
		if err := json.Unmarshal(data, &text); err != nil {
			return err
		}
		parsed, err := NewPKString(text)
		if err != nil {
			return err
		}
		*p = parsed
		return nil
	}
	var n int64
	if err := json.Unmarshal(data, &n); err != nil {
		return fmt.Errorf("primary key must be an integer or a string: %w", err)
	}
	*p = NewPKInt(n)
	return nil
}

// DeviceID is a Syncthing device identifier.
type DeviceID struct{ s string }

var deviceIDPattern = regexp.MustCompile(`^[A-Z2-7]{7}(?:-[A-Z2-7]{7}){7}$`)

// NewDeviceID validates s.
func NewDeviceID(s string) (DeviceID, error) {
	if !deviceIDPattern.MatchString(s) {
		return DeviceID{}, syncErr("Invalid Syncthing device ID %q", s)
	}
	return DeviceID{s: s}, nil
}

// String returns the ID.
func (d DeviceID) String() string { return d.s }

// MarshalText makes DeviceID a JSON string and map key.
func (d DeviceID) MarshalText() ([]byte, error) { return []byte(d.s), nil }

// UnmarshalText validates while decoding.
func (d *DeviceID) UnmarshalText(text []byte) error {
	parsed, err := NewDeviceID(string(text))
	if err != nil {
		return err
	}
	*d = parsed
	return nil
}

// FolderID is the managed Syncthing folder ID of one personal share.
type FolderID struct{ s string }

var folderIDPattern = regexp.MustCompile(`^nas-[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}-backup$`)

// FolderIDFor derives the managed folder ID of a user.
func FolderIDFor(u Username) FolderID { return FolderID{s: "nas-" + u.s + "-backup"} }

// NewFolderID validates a managed folder ID.
func NewFolderID(s string) (FolderID, error) {
	if !folderIDPattern.MatchString(s) {
		return FolderID{}, syncErr("Invalid managed Syncthing folder ID %q", s)
	}
	return FolderID{s: s}, nil
}

// String returns the ID.
func (f FolderID) String() string { return f.s }

// MarshalText makes FolderID a JSON string and map key.
func (f FolderID) MarshalText() ([]byte, error) { return []byte(f.s), nil }

// UnmarshalText validates while decoding.
func (f *FolderID) UnmarshalText(text []byte) error {
	parsed, err := NewFolderID(string(text))
	if err != nil {
		return err
	}
	*f = parsed
	return nil
}

// PublicHost is the appliance's public host name with an optional port.
type PublicHost struct{ s string }

var publicHostPattern = regexp.MustCompile(`^[A-Za-z0-9.-]+(?::[0-9]{1,5})?$`)

// NewPublicHost validates s.
func NewPublicHost(s string) (PublicHost, error) {
	if !publicHostPattern.MatchString(s) {
		return PublicHost{}, syncErr("NAS_PUBLIC_HOST is missing or invalid")
	}
	if i := strings.LastIndexByte(s, ':'); i >= 0 {
		port := 0
		for _, c := range s[i+1:] {
			port = port*10 + int(c-'0')
		}
		if port < 1 || port > 65535 {
			return PublicHost{}, syncErr("NAS_PUBLIC_HOST is missing or invalid")
		}
	}
	return PublicHost{s: s}, nil
}

// String returns the host.
func (h PublicHost) String() string { return h.s }

// BaseURL is an http(s) service root without credentials, query or fragment.
type BaseURL struct{ s string }

// NewBaseURL validates raw and removes trailing slashes.
func NewBaseURL(raw string) (BaseURL, error) {
	parsed, err := url.Parse(raw)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" ||
		parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || hasControl(raw) {
		return BaseURL{}, syncErr("Invalid service URL %q", raw)
	}
	return BaseURL{s: strings.TrimRight(raw, "/")}, nil
}

// String returns the URL.
func (b BaseURL) String() string { return b.s }

// IsZero reports whether b is unset.
func (b BaseURL) IsZero() bool { return b.s == "" }

// Attributes are the user-owned profile attributes of an Authentik object.
// They are opaque JSON preserved verbatim; only documented keys are read.
type Attributes map[string]json.RawMessage

// Clone copies the map.
func (a Attributes) Clone() Attributes {
	out := make(Attributes, len(a))
	for key, value := range a {
		out[key] = value
	}
	return out
}

// canonicalJSON re-encodes raw with sorted keys and numbers kept verbatim.
func canonicalJSON(raw json.RawMessage) string {
	var value any
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(&value); err != nil {
		return string(raw)
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return string(raw)
	}
	return string(encoded)
}

// Equal reports whether two attribute maps hold the same JSON values.
func (a Attributes) Equal(b Attributes) bool {
	if len(a) != len(b) {
		return false
	}
	for key, value := range a {
		other, ok := b[key]
		if !ok || canonicalJSON(value) != canonicalJSON(other) {
			return false
		}
	}
	return true
}

// Includes reports whether every key of want holds the same value in a.
func (a Attributes) Includes(want Attributes) bool {
	for key, value := range want {
		other, ok := a[key]
		if !ok || canonicalJSON(other) != canonicalJSON(value) {
			return false
		}
	}
	return true
}

// decodeStrict decodes exactly one JSON value into out, rejecting unknown
// fields and trailing data.
func decodeStrict(data []byte, out any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(out); err != nil {
		return err
	}
	if decoder.More() {
		return errors.New("unexpected data after the JSON document")
	}
	return nil
}

// decodeLenient decodes exactly one JSON value, ignoring unknown fields
// (upstream APIs add fields) but still rejecting wrong types.
func decodeLenient(data []byte, out any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	if err := decoder.Decode(out); err != nil {
		return err
	}
	if decoder.More() {
		return errors.New("unexpected data after the JSON document")
	}
	return nil
}

func sha256Hex(payload []byte) string {
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
}
