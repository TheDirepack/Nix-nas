// +gobra

// Package config loads the non-secret nas-secrets settings that Nix renders
// into the store. Raw JSON is decoded strictly and converted into validated
// types once; the rest of the program never sees unvalidated strings.
package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"regexp"
	// @ "strings"

	"github.com/TheDirepack/Nix-nas/go/internal/keepass"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

type rawFeatures struct {
	Observability bool `json:"observability"`
	Grafana       bool `json:"grafana"`
	Ntfy          bool `json:"ntfy"`
	NutWeb        bool `json:"nutWeb"`
	ZFSEncryption bool `json:"zfsEncryption"`
	Vaultwarden   bool `json:"vaultwarden"`
}

type raw struct {
	SchemaVersion                    int         `json:"schemaVersion"`
	Database                         string      `json:"database"`
	KeyFile                          string      `json:"keyFile"`
	Group                            string      `json:"group"`
	SecretRoot                       string      `json:"secretRoot"`
	RuntimeRoot                      string      `json:"runtimeRoot"`
	LockFile                         string      `json:"lockFile"`
	SetupState                       string      `json:"setupState"`
	ProtectedTarget                  string      `json:"protectedTarget"`
	V2SystemdState                   string      `json:"v2SystemdState"`
	BootstrapAuthentikDir            string      `json:"bootstrapAuthentikDir"`
	AuthentikRuntimeEnvironmentFile  string      `json:"authentikRuntimeEnvironmentFile"`
	AuthentikUnlockedEnvironmentFile string      `json:"authentikUnlockedEnvironmentFile"`
	AuthentikRuntimeOutpostTokenFile string      `json:"authentikRuntimeOutpostTokenFile"`
	AuthentikAPITokenFile            string      `json:"authentikApiTokenFile"`
	AuthentikRuntimeAPITokenFile     string      `json:"authentikRuntimeApiTokenFile"`
	AuthentikReadyURL                string      `json:"authentikReadyUrl"`
	BootstrapEmail                   string      `json:"bootstrapEmail"`
	OperationRunner                  string      `json:"operationRunner"`
	Features                         rawFeatures `json:"features"`
}

// Features are the optional secret consumers.
type Features struct {
	Observability, Grafana, Ntfy, NutWeb, ZFSEncryption, Vaultwarden bool
}

// Email is a bootstrap address that renders safely inside single quotes.
type Email struct{ s string }

// emailPattern is the Nix option's shape minus quotes and backslashes, so
// the value renders safely inside single quotes.
var emailPattern = regexp.MustCompile(`^[^\s@'"\\\x00-\x1f\x7f]+@[^\s@'"\\\x00-\x1f\x7f]+$`)

func (e Email) String() string { return e.s }

// Settings is the validated configuration.
type Settings struct {
	Database                         syspath.Abs
	KeyFile                          *syspath.Abs
	Group                            keepass.Group
	SecretRoot                       syspath.Abs
	RuntimeRoot                      syspath.Abs
	LockFile                         syspath.Abs
	SetupState                       syspath.Abs
	ProtectedTarget                  syspath.Target
	V2SystemdState                   syspath.Abs
	BootstrapAuthentikDir            syspath.Abs
	AuthentikRuntimeEnvironmentFile  syspath.Abs
	AuthentikUnlockedEnvironmentFile syspath.Abs
	AuthentikRuntimeOutpostTokenFile syspath.Abs
	AuthentikAPITokenFile            syspath.Abs
	AuthentikRuntimeAPITokenFile     syspath.Abs
	AuthentikReadyURL                *url.URL
	BootstrapEmail                   Email
	OperationRunner                  syspath.Abs
	Features                         Features
}

// Load reads and validates a settings file.
//
// @ ensures err == nil ==> res != nil && acc(res)
// @ ensures err == nil ==> !res.Database.IsZero() && res.Database.IsRooted()
// @ ensures err == nil ==> !res.SecretRoot.IsZero() && res.SecretRoot.IsRooted()
// @ ensures err == nil ==> !res.RuntimeRoot.IsZero() && res.RuntimeRoot.IsRooted()
// @ ensures err == nil ==> !res.LockFile.IsZero() && res.LockFile.IsRooted()
// @ ensures err == nil ==> !res.SetupState.IsZero() && res.SetupState.IsRooted()
// @ ensures err == nil ==> !res.V2SystemdState.IsZero() && res.V2SystemdState.IsRooted()
// @ ensures err == nil ==> !res.BootstrapAuthentikDir.IsZero() && res.BootstrapAuthentikDir.IsRooted()
// @ ensures err == nil ==> !res.AuthentikRuntimeEnvironmentFile.IsZero() && res.AuthentikRuntimeEnvironmentFile.IsRooted()
// @ ensures err == nil ==> !res.AuthentikUnlockedEnvironmentFile.IsZero() && res.AuthentikUnlockedEnvironmentFile.IsRooted()
// @ ensures err == nil ==> !res.AuthentikRuntimeOutpostTokenFile.IsZero() && res.AuthentikRuntimeOutpostTokenFile.IsRooted()
// @ ensures err == nil ==> !res.AuthentikAPITokenFile.IsZero() && res.AuthentikAPITokenFile.IsRooted()
// @ ensures err == nil ==> !res.AuthentikRuntimeAPITokenFile.IsZero() && res.AuthentikRuntimeAPITokenFile.IsRooted()
// @ ensures err == nil ==> !res.OperationRunner.IsZero() && res.OperationRunner.IsRooted()
// @ ensures err == nil && res.KeyFile != nil ==> acc(res.KeyFile) && !res.KeyFile.IsZero() && res.KeyFile.IsRooted()
// @ ensures err == nil ==> strings.HasSuffix(res.ProtectedTarget.String(), ".target") && !strings.HasPrefix(res.ProtectedTarget.String(), "-")
// @ ensures err == nil ==> res.AuthentikReadyURL != nil && acc(res.AuthentikReadyURL, _)
// @ ensures err == nil ==> res.AuthentikReadyURL.Scheme == "http" && res.AuthentikReadyURL.Host != "" && res.AuthentikReadyURL.User == nil
// @ decreases
func Load(path string) (res *Settings, err error) {
	data, err := os.ReadFile(path) // #nosec -- path is the Nix-pinned configuration
	if err != nil {
		return nil, fmt.Errorf("nas-secrets configuration: %w", err)
	}
	return Parse(data)
}

// abs converts one path field and records its error; it is the former
// closure of Parse.
//
// @ requires acc(errs)
// @ requires forall i int :: { &(*errs)[i] } 0 <= i && i < len(*errs) ==> acc(&(*errs)[i])
// @ ensures acc(errs)
// @ ensures forall i int :: { &(*errs)[i] } 0 <= i && i < len(*errs) ==> acc(&(*errs)[i])
// @ ensures len(*errs) >= old(len(*errs))
// @ ensures len(*errs) == old(len(*errs)) ==> !res.IsZero() && res.IsRooted()
// @ decreases
func abs(errs *[]error, label, v string) (res syspath.Abs) {
	a, err := syspath.NewAbs(v)
	if err != nil {
		*errs = append( /*@ perm(1/2), @*/ *errs, fmt.Errorf("%s: %w", label, err))
	}
	return a
}

// decode is the opaque JSON boundary: the contract grants no knowledge of the
// decoded fields, so every property of Parse holds for any decoded value.
//
// @ trusted
// @ decreases _
func decode(data []byte) (r raw, err error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	err = dec.Decode(&r)
	return r, err
}

// Parse validates a settings document.
//
// @ ensures err == nil ==> res != nil && acc(res)
// @ ensures err == nil ==> !res.Database.IsZero() && res.Database.IsRooted()
// @ ensures err == nil ==> !res.SecretRoot.IsZero() && res.SecretRoot.IsRooted()
// @ ensures err == nil ==> !res.RuntimeRoot.IsZero() && res.RuntimeRoot.IsRooted()
// @ ensures err == nil ==> !res.LockFile.IsZero() && res.LockFile.IsRooted()
// @ ensures err == nil ==> !res.SetupState.IsZero() && res.SetupState.IsRooted()
// @ ensures err == nil ==> !res.V2SystemdState.IsZero() && res.V2SystemdState.IsRooted()
// @ ensures err == nil ==> !res.BootstrapAuthentikDir.IsZero() && res.BootstrapAuthentikDir.IsRooted()
// @ ensures err == nil ==> !res.AuthentikRuntimeEnvironmentFile.IsZero() && res.AuthentikRuntimeEnvironmentFile.IsRooted()
// @ ensures err == nil ==> !res.AuthentikUnlockedEnvironmentFile.IsZero() && res.AuthentikUnlockedEnvironmentFile.IsRooted()
// @ ensures err == nil ==> !res.AuthentikRuntimeOutpostTokenFile.IsZero() && res.AuthentikRuntimeOutpostTokenFile.IsRooted()
// @ ensures err == nil ==> !res.AuthentikAPITokenFile.IsZero() && res.AuthentikAPITokenFile.IsRooted()
// @ ensures err == nil ==> !res.AuthentikRuntimeAPITokenFile.IsZero() && res.AuthentikRuntimeAPITokenFile.IsRooted()
// @ ensures err == nil ==> !res.OperationRunner.IsZero() && res.OperationRunner.IsRooted()
// @ ensures err == nil && res.KeyFile != nil ==> acc(res.KeyFile) && !res.KeyFile.IsZero() && res.KeyFile.IsRooted()
// @ ensures err == nil ==> strings.HasSuffix(res.ProtectedTarget.String(), ".target") && !strings.HasPrefix(res.ProtectedTarget.String(), "-")
// @ ensures err == nil ==> res.AuthentikReadyURL != nil && acc(res.AuthentikReadyURL, _)
// @ ensures err == nil ==> res.AuthentikReadyURL.Scheme == "http" && res.AuthentikReadyURL.Host != "" && res.AuthentikReadyURL.User == nil
// @ decreases
func Parse(data []byte) (res *Settings, err error) {
	r, derr := decode(data)
	if derr != nil {
		return nil, fmt.Errorf("nas-secrets configuration: %w", derr)
	}
	if r.SchemaVersion != 1 {
		return nil, fmt.Errorf("nas-secrets configuration: unsupported schemaVersion %d", r.SchemaVersion)
	}
	var errs /*@@@*/ []error
	s := &Settings{
		Database:                         abs(&errs, "database", r.Database),
		SecretRoot:                       abs(&errs, "secretRoot", r.SecretRoot),
		RuntimeRoot:                      abs(&errs, "runtimeRoot", r.RuntimeRoot),
		LockFile:                         abs(&errs, "lockFile", r.LockFile),
		SetupState:                       abs(&errs, "setupState", r.SetupState),
		V2SystemdState:                   abs(&errs, "v2SystemdState", r.V2SystemdState),
		BootstrapAuthentikDir:            abs(&errs, "bootstrapAuthentikDir", r.BootstrapAuthentikDir),
		AuthentikRuntimeEnvironmentFile:  abs(&errs, "authentikRuntimeEnvironmentFile", r.AuthentikRuntimeEnvironmentFile),
		AuthentikUnlockedEnvironmentFile: abs(&errs, "authentikUnlockedEnvironmentFile", r.AuthentikUnlockedEnvironmentFile),
		AuthentikRuntimeOutpostTokenFile: abs(&errs, "authentikRuntimeOutpostTokenFile", r.AuthentikRuntimeOutpostTokenFile),
		AuthentikAPITokenFile:            abs(&errs, "authentikApiTokenFile", r.AuthentikAPITokenFile),
		AuthentikRuntimeAPITokenFile:     abs(&errs, "authentikRuntimeApiTokenFile", r.AuthentikRuntimeAPITokenFile),
		OperationRunner:                  abs(&errs, "operationRunner", r.OperationRunner),
		Features:                         Features(r.Features),
	}
	if r.KeyFile != "" {
		k /*@@@*/ := abs(&errs, "keyFile", r.KeyFile)
		s.KeyFile = &k
	}
	if s.Group, err = keepass.NewGroup(r.Group); err != nil {
		errs = append( /*@ perm(1/2), @*/ errs, err)
	}
	if s.ProtectedTarget, err = syspath.NewTarget(r.ProtectedTarget); err != nil {
		errs = append( /*@ perm(1/2), @*/ errs, err)
	}
	u, err := url.Parse(r.AuthentikReadyURL)
	if err != nil || u.Scheme != "http" || u.Host == "" || u.User != nil {
		errs = append( /*@ perm(1/2), @*/ errs, fmt.Errorf("authentikReadyUrl must be a plain http URL"))
	}
	s.AuthentikReadyURL = u
	if !emailPattern.MatchString(r.BootstrapEmail) {
		errs = append( /*@ perm(1/2), @*/ errs, fmt.Errorf("bootstrapEmail is not a plain address"))
	}
	s.BootstrapEmail = Email{s: r.BootstrapEmail}
	if len(errs) > 0 {
		return nil, fmt.Errorf("nas-secrets configuration: %v", errs)
	}
	return s, nil
}
