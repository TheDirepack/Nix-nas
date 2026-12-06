// +gobra

// @ dup pkgInvariant ErrWrongPassword != nil && ErrListing != nil

// Package keepass drives keepassxc-cli. A Session exists only after the
// database accepted the password, so no entry operation can run against a
// locked database. Entries are a closed enum: callers cannot address
// arbitrary KeePass paths.
package keepass

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/cmdexec"
	"github.com/TheDirepack/Nix-nas/go/internal/secret"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

// WrongPasswordMarker is the stderr line nas-unlock-api maps to HTTP 401.
const WrongPasswordMarker = "Unable to unlock the KeePassXC database."

// Entry names one managed KeePass item.
type Entry int

// Managed entries.
const (
	AuthentikSecretKey Entry = iota
	AuthentikBootstrapToken
	AuthentikAPIToken
	AuthentikBootstrapPassword
	AuthentikOutpostToken
	StateBundleSigningKey
	GrafanaSecretKey
	NtfyAdminPassword
	NtfyAlertTopic
	NutWebguiServerKey
	ZFSDatasetKey
	VaultwardenOIDCClientSecret
	VaultwardenAdmin
)

// @ ghost
// @ pure
// @ decreases
// @ func (e Entry) Valid() bool { return AuthentikSecretKey <= e && e <= VaultwardenAdmin }

// @ ghost
// @ pure
// @ decreases
// @ func (e Entry) KeySpec() string { return e == 0 ? "authentik-secret-key" : e == 1 ? "authentik-bootstrap-token" : e == 2 ? "authentik-api-token" : e == 3 ? "authentik-bootstrap-password" : e == 4 ? "authentik-outpost-token" : e == 5 ? "state-bundle-signing-key" : e == 6 ? "grafana-secret-key" : e == 7 ? "ntfy-admin-password" : e == 8 ? "ntfy-alert-topic" : e == 9 ? "nut-webgui-server-key" : e == 10 ? "zfs-dataset-key" : e == 11 ? "vaultwarden-oidc-client-secret" : e == 12 ? "vaultwarden-admin" : "" }

// KeysDistinct is the KP-01 lemma: titles of distinct entries differ.
//
// @ ghost
// @ ensures forall a, b Entry :: { a.KeySpec(), b.KeySpec() } a.Valid() && b.Valid() && a != b ==> a.KeySpec() != b.KeySpec()
// @ decreases
// @ func KeysDistinct() {}

// Key is the entry title inside the managed group.
//
// @ requires e.Valid()
// @ ensures res == e.KeySpec() && res != ""
// @ decreases
func (e Entry) Key() (res string) {
	switch e {
	case AuthentikSecretKey:
		return "authentik-secret-key"
	case AuthentikBootstrapToken:
		return "authentik-bootstrap-token"
	case AuthentikAPIToken:
		return "authentik-api-token"
	case AuthentikBootstrapPassword:
		return "authentik-bootstrap-password"
	case AuthentikOutpostToken:
		return "authentik-outpost-token"
	case StateBundleSigningKey:
		return "state-bundle-signing-key"
	case GrafanaSecretKey:
		return "grafana-secret-key"
	case NtfyAdminPassword:
		return "ntfy-admin-password"
	case NtfyAlertTopic:
		return "ntfy-alert-topic"
	case NutWebguiServerKey:
		return "nut-webgui-server-key"
	case ZFSDatasetKey:
		return "zfs-dataset-key"
	case VaultwardenOIDCClientSecret:
		return "vaultwarden-oidc-client-secret"
	case VaultwardenAdmin:
		return "vaultwarden-admin"
	}
	panic(fmt.Sprintf("keepass: unknown entry %d", int(e)))
}

// Group is the managed KeePass group name.
type Group struct{ s string }

// NewGroup rejects path separators and control characters.
//
// @ ensures err == nil ==> res.ArgValue() == s && s != "" && s != "." && s != ".."
// @ ensures err == nil ==> forall i int :: { s[i] } 0 <= i && i < len(s) ==> s[i] != '/' && s[i] != 0 && s[i] != '\n' && s[i] != '\r'
// @ decreases
func NewGroup(s string) (res Group, err error) {
	n, err := syspath.NewName(s)
	if err != nil {
		return Group{}, fmt.Errorf("invalid KeePass group: %w", err)
	}
	return Group{s: n.String()}, nil
}

// @ ghost
// @ pure
// @ decreases
// @ func (g Group) ArgValid() bool { return true }

// @ ghost
// @ pure
// @ decreases
// @ func (g Group) ArgValue() string { return g.s }

// ArgString renders the argument for a child process.
//
// @ ensures res == g.ArgValue()
// @ decreases
func (g Group) ArgString() (res string) { return g.s }

type entryPath struct {
	group Group
	entry Entry
}

// @ ghost
// @ pure
// @ decreases
// @ func (p entryPath) ArgValid() bool { return p.entry.Valid() }

// @ ghost
// @ pure
// @ decreases
// @ func (p entryPath) ArgValue() string { return p.group.s + "/" + p.entry.KeySpec() }

// @ requires p.ArgValid()
// ArgString renders the argument for a child process.
//
// @ ensures res == p.ArgValue()
// @ decreases
func (p entryPath) ArgString() (res string) { return p.group.s + "/" + p.entry.Key() }

// Database is a configured, still locked KDBX.
type Database struct {
	Path    syspath.Abs
	KeyFile *syspath.Abs
	Group   Group
	Runner  cmdexec.Runner
}

// ErrWrongPassword means keepassxc-cli refused the password (or key file).
var ErrWrongPassword = errors.New(WrongPasswordMarker)

// @ requires acc(d, _) && (d.KeyFile != nil ==> acc(d.KeyFile, _))
// @ requires forall i int :: { &extra[i] } 0 <= i && i < len(extra) ==> acc(&extra[i], 1/2) && extra[i] != nil && extra[i].ArgValid()
// @ ensures forall i int :: { &res[i] } 0 <= i && i < len(res) ==> acc(&res[i]) && res[i] != nil && res[i].ArgValid()
// @ ensures len(res) >= 2
// @ decreases
func (d *Database) base(sub string, extra ...cmdexec.Arg) (res []cmdexec.Arg) {
	args := []cmdexec.Arg{cmdexec.Word(sub), cmdexec.Word("--quiet")}
	if d.KeyFile != nil {
		args = append( /*@ perm(1/2), @*/ args, cmdexec.Word("--key-file"), *d.KeyFile)
	}
	return append( /*@ perm(1/2), @*/ args, []cmdexec.Arg(extra)...)
}

// Unlock verifies the password with db-info and returns a session that owns
// the password until Close.
//
// @ requires ctx != nil && acc(d, _) && d.Runner != nil && acc(d.Runner.Mem(), _) && (d.KeyFile != nil ==> acc(d.KeyFile, _))
// @ requires pw.Inner().Mem()
// @ ensures acc(d, _)
// @ ensures err == nil ==> out != nil && out.Mem() && out.DB() == d
// @ ensures err != nil ==> pw.Inner().Mem()
func (d *Database) Unlock(ctx context.Context, pw secret.KeePassPassword) (out *Session, err error) {
	// @ openDupPkgInv
	c := cmdexec.New(cmdexec.KeePassXC, d.base("db-info", d.Path)...).WithStdin(secret.Lines(pw))
	res, err := d.Runner.Run(ctx, c)
	if err != nil {
		return nil, err
	}
	if !res.OK() {
		return nil, ErrWrongPassword
	}
	// @ assert res.OK()
	out = &Session{db: d, pw: pw}
	// @ fold out.Mem()
	return out, nil
}

// Session is an unlocked database.
type Session struct {
	db *Database
	pw secret.KeePassPassword
}

// @ pred (s *Session) Mem() {
// @ 	acc(s) && s.db != nil && acc(s.db, _) && s.db.Runner != nil && acc(s.db.Runner.Mem(), _) && (s.db.KeyFile != nil ==> acc(s.db.KeyFile, _)) && s.pw.Inner().Mem()
// @ }

// @ ghost
// @ requires acc(s.Mem(), _)
// @ pure
// @ decreases
// @ func (s *Session) DB() *Database { return unfolding acc(s.Mem(), _) in s.db }

// Close destroys the password.
//
// @ preserves s.Mem()
func (s *Session) Close() {
	// @ unfold s.Mem()
	s.pw.Destroy()
	// @ fold s.Mem()
}

// @ preserves acc(s.Mem(), 1/4)
// @ requires forall i int :: { &extra[i] } 0 <= i && i < len(extra) ==> acc(&extra[i]) && extra[i] != nil && extra[i].ArgValid()
// @ ensures res.Inv() && res.Prog() == cmdexec.KeePassXC && !res.HasStdin()
// @ ensures res.NArgs() >= 2
// @ decreases
func (s *Session) cli(sub string, extra ...cmdexec.Arg) (res cmdexec.Command) {
	// @ unfold acc(s.Mem(), 1/4)
	res = cmdexec.New(cmdexec.KeePassXC, s.db.base(sub, []cmdexec.Arg(extra)...)...)
	// @ fold acc(s.Mem(), 1/4)
	return res
}

// @ requires e.Valid()
// @ preserves acc(s.Mem(), 1/4)
// @ ensures res.ArgValid() && res.entry == e
// @ decreases
func (s *Session) path(e Entry) (res entryPath) {
	// @ unfold acc(s.Mem(), 1/4)
	res = entryPath{group: s.db.Group, entry: e}
	// @ fold acc(s.Mem(), 1/4)
	return res
}

// EnsureGroup creates the managed group when it is missing.
//
// @ requires ctx != nil
// @ preserves acc(s.Mem(), 1/2)
func (s *Session) EnsureGroup(ctx context.Context) error {
	// @ openDupPkgInv
	// @ unfold acc(s.Mem(), 1/4)
	ls := s.cli("ls", s.db.Path, s.db.Group).WithStdin(secret.Lines(s.pw))
	if res, err := s.db.Runner.Run(ctx, ls); err == nil && res.OK() {
		// @ fold acc(s.Mem(), 1/4)
		return nil
	} else if ctx.Err() != nil {
		// @ fold acc(s.Mem(), 1/4)
		return ctx.Err()
	}
	mk := s.cli("mkdir", s.db.Path, s.db.Group).WithStdin(secret.Lines(s.pw))
	res, err := s.db.Runner.Run(ctx, mk)
	if err != nil || !res.OK() {
		err = fmt.Errorf("Unable to ensure KeePassXC group: %s", s.db.Group.s)
		// @ fold acc(s.Mem(), 1/4)
		return err
	}
	// @ fold acc(s.Mem(), 1/4)
	return nil
}

// ErrListing means the group listing failed; callers must not guess.
var ErrListing = errors.New("Unable to inspect the KeePassXC secret group.")

// Has reports exact membership in the flattened group listing.
//
// @ requires ctx != nil
// @ preserves acc(s.Mem(), 1/2)
// @ requires e.Valid()
func (s *Session) Has(ctx context.Context, e Entry) (bool, error) {
	// @ openDupPkgInv
	// @ unfold acc(s.Mem(), 1/4)
	c := s.cli("ls", cmdexec.Word("--flatten"), s.db.Path, s.db.Group).WithStdin(secret.Lines(s.pw)).Stdout(cmdexec.Capture)
	res, err := s.db.Runner.Run(ctx, c)
	// @ fold acc(s.Mem(), 1/4)
	if err != nil || !res.OK() {
		return false, ErrListing
	}
	lines := strings.Split(string(res.Stdout), "\n")
	// @ invariant acc(s.Mem(), 1/2)
	// @ invariant forall i int :: { &lines[i] } 0 <= i && i < len(lines) ==> acc(&lines[i], 1/2)
	// @ invariant 0 <= li && li <= len(lines)
	// @ invariant forall i int :: { &lines[i] } 0 <= i && i < li ==> lines[i] != e.KeySpec()
	// @ decreases len(lines) - li
	for li := 0; li < len(lines); li++ {
		if lines[li] == e.Key() {
			return true, nil
		}
	}
	// @ assert forall i int :: { &lines[i] } 0 <= i && i < len(lines) ==> lines[i] != e.KeySpec()
	return false, nil
}

// Store adds or replaces the entry's password attribute.
//
// @ requires ctx != nil && value != nil
// @ preserves acc(s.Mem(), 1/2) && acc(value.Inner().Mem(), 1/16)
// @ requires e.Valid()
func (s *Session) Store(ctx context.Context, e Entry, value secret.Holder) error {
	// @ openDupPkgInv
	present, err := s.Has(ctx, e)
	if err != nil {
		return err
	}
	// @ unfold acc(s.Mem(), 1/4)
	sub := "add"
	if present {
		sub = "edit"
	}
	// @ assert (sub == "edit") == present
	payload := secret.Lines(s.pw, value)
	defer payload.Destroy()
	c := s.cli(sub, cmdexec.Word("-p"), s.db.Path, s.path(e)).WithStdin(payload)
	res, err := s.db.Runner.Run(ctx, c)
	// @ unfold c.Inv()
	if err != nil {
		// @ fold acc(s.Mem(), 1/4)
		return err
	}
	if !res.OK() {
		// @ fold acc(s.Mem(), 1/4)
		return fmt.Errorf("Unable to store KeePassXC entry: %s", s.path(e).ArgString())
	}
	// @ fold acc(s.Mem(), 1/4)
	return nil
}

// Remove deletes the entry when present; a failed delete is an error.
//
// @ requires ctx != nil
// @ preserves acc(s.Mem(), 1/2)
// @ requires e.Valid()
func (s *Session) Remove(ctx context.Context, e Entry) error {
	// @ openDupPkgInv
	present, err := s.Has(ctx, e)
	if err != nil || !present {
		return err
	}
	// @ unfold acc(s.Mem(), 1/4)
	c := s.cli("rm", s.db.Path, s.path(e)).WithStdin(secret.Lines(s.pw))
	res, err := s.db.Runner.Run(ctx, c)
	if err != nil || !res.OK() {
		// @ fold acc(s.Mem(), 1/4)
		return fmt.Errorf("Unable to remove KeePassXC entry: %s", s.path(e).ArgString())
	}
	// @ fold acc(s.Mem(), 1/4)
	return nil
}

// Get returns the entry's protected password; empty values are errors.
//
// @ requires ctx != nil
// @ preserves acc(s.Mem(), 1/2)
// @ requires e.Valid()
// @ ensures resSecret.Mem()
func (s *Session) Get(ctx context.Context, e Entry) (resSecret secret.Secret, err error) {
	// @ openDupPkgInv
	// @ unfold acc(s.Mem(), 1/4)
	c := s.cli("show", cmdexec.Word("--show-protected"), cmdexec.Word("-a"), cmdexec.Word("Password"), s.db.Path, s.path(e)).
		WithStdin(secret.Lines(s.pw))
	value, res, err := s.db.Runner.RunSecret(ctx, c)
	if err != nil || !res.OK() {
		value.Destroy()
		// @ fold acc(s.Mem(), 1/4)
		return secret.Empty(), fmt.Errorf("Unable to retrieve KeePassXC entry: %s", s.path(e).ArgString())
	}
	value = secret.TrimTrailingNewlines(value)
	if value.Empty() {
		// @ fold acc(s.Mem(), 1/4)
		return secret.Empty(), fmt.Errorf("KeePassXC returned an empty password for: %s", s.path(e).ArgString())
	}
	// @ fold acc(s.Mem(), 1/4)
	return value, nil
}

// GetOptional returns ok=false when the entry is absent.
//
// @ requires ctx != nil
// @ preserves acc(s.Mem(), 1/2)
// @ requires e.Valid()
// @ ensures resSecret.Mem()
func (s *Session) GetOptional(ctx context.Context, e Entry) (resSecret secret.Secret, ok bool, err error) {
	present, err := s.Has(ctx, e)
	if err != nil || !present {
		return secret.Empty(), false, err
	}
	v, err := s.Get(ctx, e)
	return v, err == nil, err
}
