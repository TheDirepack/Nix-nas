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

	"github.com/TheDirepack/Nix-nas/go/internal/cmdexec"
	"github.com/TheDirepack/Nix-nas/go/internal/secret"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

// declassify states that a value derived from the KeePass database listing
// or from the context deadline is the same in both executions of the
// information-flow proof (A-10).
//
// @ ghost
// @ ensures low(b)
// @ decreases
// @ func declassify(b bool)

// @ ghost
// @ ensures low(v)
// @ decreases
// @ func declassifyInt(v int)

// runLow and runSecretLow run a command whose argv is public and report the
// outcome as public (A-10): the Runner contract itself carries no
// information-flow spec.
//
// @ preserves acc(r.Mem(), _)
// @ requires ctx != nil && r != nil && c.Inv()
// @ requires low(c.Prog()) && low(c.NArgs()) && low(c.HasStdin())
// @ requires forall i int :: { c.ArgAt(i) } 0 <= i && i < c.NArgs() ==> low(c.ArgAt(i).ArgValue())
// @ ensures c.Inv()
// @ ensures c.HasStdin() ==> c.Stdin() == old(c.Stdin())
// @ ensures forall i int :: { &res.Stdout[i] } 0 <= i && i < len(res.Stdout) ==> acc(&res.Stdout[i])
// @ ensures forall i int :: { &res.Stderr[i] } 0 <= i && i < len(res.Stderr) ==> acc(&res.Stderr[i])
// @ ensures low(err != nil) && low(res.Code)
func runLow(ctx context.Context, r cmdexec.Runner, c cmdexec.Command) (res cmdexec.Result, err error) {
	res, err = r.Run(ctx, c)
	// @ declassify(err != nil)
	// @ declassifyInt(res.Code)
	return res, err
}

// @ preserves acc(r.Mem(), _)
// @ requires ctx != nil && r != nil && c.Inv()
// @ requires low(c.Prog()) && low(c.NArgs()) && low(c.HasStdin())
// @ requires forall i int :: { c.ArgAt(i) } 0 <= i && i < c.NArgs() ==> low(c.ArgAt(i).ArgValue())
// @ ensures c.Inv()
// @ ensures c.HasStdin() ==> c.Stdin() == old(c.Stdin())
// @ ensures s.Mem()
// @ ensures res.Stdout == nil
// @ ensures forall i int :: { &res.Stderr[i] } 0 <= i && i < len(res.Stderr) ==> acc(&res.Stderr[i])
// @ ensures low(err != nil) && low(res.Code)
func runSecretLow(ctx context.Context, r cmdexec.Runner, c cmdexec.Command) (s secret.Secret, res cmdexec.Result, err error) {
	s, res, err = r.RunSecret(ctx, c)
	// @ declassify(err != nil)
	// @ declassifyInt(res.Code)
	return s, res, err
}

// ExitWrongPassword is the nas-secrets status for a refused password, which
// nas-unlock-api maps to HTTP 401.
const ExitWrongPassword = 75

// Entry names one managed KeePass item.
type Entry int

// Managed entries.
const (
	AuthentikSecretKey Entry = iota
	AuthentikBootstrapToken
	AuthentikAPIToken
	AuthentikBootstrapPassword
	AuthentikOutpostToken
	NtfyAdminPassword
	NtfyAlertTopic
	NutWebguiServerKey
	StorageKey
	ApplicationSignInKey
	VaultwardenAdmin
	CloudSyncConfig
	BackupSecretsKey
	TailscaleAuthKey
	NetbirdSetupKey
	StorageLayout
)

// @ ghost
// @ pure
// @ decreases
// @ func (e Entry) Valid() bool { return AuthentikSecretKey <= e && e <= StorageLayout }

// @ ghost
// @ pure
// @ decreases
// @ func (e Entry) KeySpec() string { return e == 0 ? "authentik-secret-key" : e == 1 ? "authentik-bootstrap-token" : e == 2 ? "authentik-api-token" : e == 3 ? "authentik-bootstrap-password" : e == 4 ? "authentik-outpost-token" : e == 5 ? "ntfy-admin-password" : e == 6 ? "ntfy-alert-topic" : e == 7 ? "nut-webgui-server-key" : e == 8 ? "storage-key" : e == 9 ? "application-sign-in-key" : e == 10 ? "vaultwarden-admin" : e == 11 ? "cloud-sync-rclone-config" : e == 12 ? "backup-secrets-key" : e == 13 ? "tailscale-auth-key" : e == 14 ? "netbird-setup-key" : e == 15 ? "storage-layout" : "" }

// KeysDistinct is the KP-01 lemma: titles of distinct entries differ.
//
// @ ghost
// @ ensures forall a, b Entry :: { a.KeySpec(), b.KeySpec() } a.Valid() && b.Valid() && a != b ==> a.KeySpec() != b.KeySpec()
// @ decreases
// @ func KeysDistinct() {}

// Key is the entry title inside the managed group.
//
// @ requires e.Valid() && low(e)
// @ ensures res == e.KeySpec() && res != "" && low(res)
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
	case NtfyAdminPassword:
		return "ntfy-admin-password"
	case NtfyAlertTopic:
		return "ntfy-alert-topic"
	case NutWebguiServerKey:
		return "nut-webgui-server-key"
	case StorageKey:
		return "storage-key"
	case ApplicationSignInKey:
		return "application-sign-in-key"
	case VaultwardenAdmin:
		return "vaultwarden-admin"
	case CloudSyncConfig:
		return "cloud-sync-rclone-config"
	case BackupSecretsKey:
		return "backup-secrets-key"
	case TailscaleAuthKey:
		return "tailscale-auth-key"
	case NetbirdSetupKey:
		return "netbird-setup-key"
	case StorageLayout:
		return "storage-layout"
	}
	panic(fmt.Sprintf("keepass: unknown entry %d", int(e)))
}

// Group is the managed KeePass group name.
type Group struct{ s string }

// NewGroup rejects path separators and control characters.
//
// @ ensures err == nil ==> res.ArgValue() == s && syspath.NameSpec(s)
// @ decreases
func NewGroup(s string) (res Group, err error) {
	n, err := syspath.NewName(s)
	if err != nil {
		res, err = Group{}, fmt.Errorf("invalid KeePass group: %w", err)
	} else {
		res = Group{s: n.String()}
	}
	return res, err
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

// word renders the entry address as a literal argv element.
//
// @ requires p.ArgValid() && low(p.group) && low(p.entry)
// @ ensures res.ArgValue() == p.ArgValue() && low(res.ArgValue())
// @ decreases
func (p entryPath) word() (res cmdexec.Word) {
	return cmdexec.Word(p.group.s + "/" + p.entry.Key())
}

// Database is a configured, still locked KDBX.
type Database struct {
	Path    syspath.Abs
	KeyFile *syspath.Abs
	Group   Group
	Runner  cmdexec.Runner
}

// ErrWrongPassword means keepassxc-cli refused the password (or key file).
var ErrWrongPassword = errors.New("Unable to unlock the KeePassXC database.")

// @ requires acc(d, _) && (d.KeyFile != nil ==> acc(d.KeyFile, _))
// @ requires forall i int :: { &extra[i] } 0 <= i && i < len(extra) ==> acc(&extra[i], 1/2) && extra[i] != nil && extra[i].ArgValid()
// @ requires low(sub) && low(len(extra)) && low(d.KeyFile != nil)
// @ requires d.KeyFile != nil ==> low(*d.KeyFile)
// @ requires forall i int :: { &extra[i] } 0 <= i && i < len(extra) ==> low(extra[i].ArgValue())
// @ ensures forall i int :: { &res[i] } 0 <= i && i < len(res) ==> acc(&res[i]) && res[i] != nil && res[i].ArgValid()
// @ ensures len(res) >= 2
// @ ensures low(len(res)) && forall i int :: { &res[i] } 0 <= i && i < len(res) ==> low(res[i].ArgValue())
// @ decreases
func (d *Database) base(sub string, extra ...cmdexec.Arg) (res []cmdexec.Arg) {
	args := []cmdexec.Arg{cmdexec.Word(sub), cmdexec.Word("--quiet")}
	if d.KeyFile != nil {
		args = append( /*@ perm(1/2), @*/ args, cmdexec.Word("--key-file"), *d.KeyFile)
	}
	return append( /*@ perm(1/2), @*/ args, []cmdexec.Arg(extra)...)
}

// Unlock reads all entries at once, because every start of keepassxc-cli repeats the
// slow derivation of the key. The session owns them and the password until Close.
//
// @ requires ctx != nil && acc(d, _) && d.Runner != nil && acc(d.Runner.Mem(), _) && (d.KeyFile != nil ==> acc(d.KeyFile, _))
// @ requires pw.Inner().Mem()
// @ requires low(d.Path) && low(d.KeyFile != nil) && (d.KeyFile != nil ==> low(*d.KeyFile))
// @ ensures acc(d, _)
// @ ensures err == nil ==> out != nil && out.Mem() && out.DB() == d
// @ ensures err != nil ==> pw.Inner().Mem()
func (d *Database) Unlock(ctx context.Context, pw secret.KeePassPassword) (out *Session, err error) {
	// @ openDupPkgInv
	c := cmdexec.New(cmdexec.KeePassXC, d.base("export", cmdexec.Word("--format"), cmdexec.Word("csv"), d.Path)...).WithStdin(secret.Lines(pw))
	table, res, err := runSecretLow(ctx, d.Runner, c)
	if err != nil {
		table.Destroy()
		return nil, err
	}
	if !res.OK() {
		table.Destroy()
		return nil, ErrWrongPassword
	}
	// @ assert res.OK()
	out = &Session{db: d, pw: pw, table: table}
	// @ fold out.Mem()
	return out, nil
}

// Session is an unlocked database.
type Session struct {
	db *Database
	pw secret.KeePassPassword
	// table is the export of the database, and stale says that it changed since.
	table secret.Secret
	stale bool
}

// @ pred (s *Session) Mem() {
// @ 	acc(s) && s.db != nil && acc(s.db, _) && s.db.Runner != nil && acc(s.db.Runner.Mem(), _) && (s.db.KeyFile != nil ==> acc(s.db.KeyFile, _)) && s.pw.Inner().Mem() && s.table.Mem()
// @ }

// @ ghost
// @ requires acc(s.Mem(), _)
// @ pure
// @ decreases
// @ func (s *Session) DB() *Database { return unfolding acc(s.Mem(), _) in s.db }

// @ ghost
// @ requires acc(s.Mem(), _)
// @ pure
// @ decreases
// @ func (s *Session) DBPath() syspath.Abs { return unfolding acc(s.Mem(), _) in s.db.Path }

// @ ghost
// @ requires acc(s.Mem(), _)
// @ pure
// @ decreases
// @ func (s *Session) DBGroup() Group { return unfolding acc(s.Mem(), _) in s.db.Group }

// @ ghost
// @ requires acc(s.Mem(), _)
// @ pure
// @ decreases
// @ func (s *Session) KeyFilePresent() bool { return unfolding acc(s.Mem(), _) in s.db.KeyFile != nil }

// @ ghost
// @ requires acc(s.Mem(), _) && s.KeyFilePresent()
// @ pure
// @ decreases
// @ func (s *Session) KeyFilePath() syspath.Abs { return unfolding acc(s.Mem(), _) in *s.db.KeyFile }

// Close destroys the password and the entries.
//
// @ preserves s.Mem()
func (s *Session) Close() {
	// @ unfold s.Mem()
	s.pw.Destroy()
	s.table.Destroy()
	// @ fold s.Mem()
}

// @ preserves acc(s.Mem(), 1/4)
// @ requires forall i int :: { &extra[i] } 0 <= i && i < len(extra) ==> acc(&extra[i]) && extra[i] != nil && extra[i].ArgValid()
// @ requires low(sub) && low(len(extra)) && low(s.KeyFilePresent())
// @ requires s.KeyFilePresent() ==> low(s.KeyFilePath())
// @ requires forall i int :: { &extra[i] } 0 <= i && i < len(extra) ==> low(extra[i].ArgValue())
// @ ensures res.Inv() && res.Prog() == cmdexec.KeePassXC && !res.HasStdin()
// @ ensures res.NArgs() >= 2
// @ ensures s.DBPath() == old(s.DBPath()) && s.DBGroup() == old(s.DBGroup()) && s.KeyFilePresent() == old(s.KeyFilePresent())
// @ ensures old(s.KeyFilePresent()) ==> s.KeyFilePath() == old(s.KeyFilePath())
// @ ensures low(res.Prog()) && low(res.NArgs())
// @ ensures forall i int :: { res.ArgAt(i) } 0 <= i && i < res.NArgs() ==> low(res.ArgAt(i).ArgValue())
// @ decreases
func (s *Session) cli(sub string, extra ...cmdexec.Arg) (res cmdexec.Command) {
	// @ unfold acc(s.Mem(), 1/4)
	res = cmdexec.New(cmdexec.KeePassXC, s.db.base(sub, []cmdexec.Arg(extra)...)...)
	// @ fold acc(s.Mem(), 1/4)
	return res
}

// @ requires e.Valid()
// @ preserves acc(s.Mem(), 1/4)
// @ ensures res.ArgValid() && res.entry == e && res.group == old(s.DBGroup())
// @ ensures s.DBPath() == old(s.DBPath()) && s.DBGroup() == old(s.DBGroup()) && s.KeyFilePresent() == old(s.KeyFilePresent())
// @ ensures old(s.KeyFilePresent()) ==> s.KeyFilePath() == old(s.KeyFilePath())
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
// @ preserves s.Mem()
// @ requires low(s.DBPath()) && low(s.DBGroup()) && low(s.KeyFilePresent())
// @ requires s.KeyFilePresent() ==> low(s.KeyFilePath())
func (s *Session) EnsureGroup(ctx context.Context) error {
	// @ openDupPkgInv
	// @ unfold acc(s.Mem(), 1/4)
	ls := s.cli("ls", s.db.Path, s.db.Group).WithStdin(secret.Lines(s.pw))
	lsRes, lsErr := runLow(ctx, s.db.Runner, ls)
	if lsErr == nil && lsRes.OK() {
		// @ fold acc(s.Mem(), 1/4)
		return nil
	}
	cerr := ctx.Err()
	// @ declassify(cerr != nil)
	if cerr != nil {
		// @ fold acc(s.Mem(), 1/4)
		return cerr
	}
	mk := s.cli("mkdir", s.db.Path, s.db.Group).WithStdin(secret.Lines(s.pw))
	res, err := runLow(ctx, s.db.Runner, mk)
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

// refresh reads the entries again after a change.
//
// @ requires ctx != nil
// @ preserves s.Mem()
// @ requires low(s.DBPath()) && low(s.DBGroup()) && low(s.KeyFilePresent())
// @ requires s.KeyFilePresent() ==> low(s.KeyFilePath())
// @ ensures low(err != nil)
// @ ensures s.DBPath() == old(s.DBPath()) && s.DBGroup() == old(s.DBGroup()) && s.KeyFilePresent() == old(s.KeyFilePresent())
// @ ensures old(s.KeyFilePresent()) ==> s.KeyFilePath() == old(s.KeyFilePath())
func (s *Session) refresh(ctx context.Context) (err error) {
	// @ openDupPkgInv
	// @ unfold s.Mem()
	stale := s.stale
	// @ fold s.Mem()
	// @ declassify(stale)
	if !stale {
		return nil
	}
	// @ unfold acc(s.Mem(), 1/4)
	c := s.cli("export", cmdexec.Word("--format"), cmdexec.Word("csv"), s.db.Path).WithStdin(secret.Lines(s.pw))
	table, res, err := runSecretLow(ctx, s.db.Runner, c)
	// @ fold acc(s.Mem(), 1/4)
	if err != nil || !res.OK() {
		table.Destroy()
		return ErrListing
	}
	// @ unfold s.Mem()
	s.table.Destroy()
	s.table, s.stale = table, false
	// @ fold s.Mem()
	return nil
}

// changed notes that the entries must be read again.
//
// @ preserves s.Mem()
// @ ensures s.DBPath() == old(s.DBPath()) && s.DBGroup() == old(s.DBGroup()) && s.KeyFilePresent() == old(s.KeyFilePresent())
// @ ensures old(s.KeyFilePresent()) ==> s.KeyFilePath() == old(s.KeyFilePath())
// @ decreases
func (s *Session) changed() {
	// @ unfold s.Mem()
	s.stale = true
	// @ fold s.Mem()
}

// Has reports whether the managed group holds the entry.
//
// @ requires ctx != nil
// @ preserves s.Mem()
// @ requires e.Valid()
// @ requires low(e) && low(s.DBPath()) && low(s.DBGroup()) && low(s.KeyFilePresent())
// @ requires s.KeyFilePresent() ==> low(s.KeyFilePath())
// @ ensures low(found) && low(err != nil)
// @ ensures s.DBPath() == old(s.DBPath()) && s.DBGroup() == old(s.DBGroup()) && s.KeyFilePresent() == old(s.KeyFilePresent())
// @ ensures old(s.KeyFilePresent()) ==> s.KeyFilePath() == old(s.KeyFilePath())
func (s *Session) Has(ctx context.Context, e Entry) (found bool, err error) {
	if err := s.refresh(ctx); err != nil {
		return false, err
	}
	// @ unfold acc(s.Mem(), 1/4)
	value, found := s.table.TablePassword(s.db.Group.s, e.Key())
	// @ fold acc(s.Mem(), 1/4)
	value.Destroy()
	// @ declassify(found)
	return found, nil
}

// storeInput is the stdin of a store: the database password, then the value.
//
// @ requires value != nil
// @ preserves acc(s.Mem(), 1/4) && acc(value.Inner().Mem(), 1/16)
// @ ensures res.Inner().Mem()
// @ decreases
func (s *Session) storeInput(value secret.Holder) (res secret.Payload) {
	// @ unfold acc(s.Mem(), 1/4)
	holders := []secret.Holder{s.pw, value}
	res = secret.Lines(holders...)
	// @ assert holders[0].Inner() elem secret.HolderSecrets(seq(holders))
	// @ assert holders[1].Inner() elem secret.HolderSecrets(seq(holders))
	// @ fold acc(s.Mem(), 1/4)
	return res
}

// Store adds or replaces the entry's password attribute.
//
// @ requires ctx != nil && value != nil
// @ preserves s.Mem() && acc(value.Inner().Mem(), 1/16)
// @ requires e.Valid()
// @ requires low(e) && low(s.DBPath()) && low(s.DBGroup()) && low(s.KeyFilePresent())
// @ requires s.KeyFilePresent() ==> low(s.KeyFilePath())
func (s *Session) Store(ctx context.Context, e Entry, value secret.Holder) error {
	// @ openDupPkgInv
	present, err := s.Has(ctx, e)
	if err != nil {
		return err
	}
	sub := "add"
	if present {
		sub = "edit"
	}
	// @ assert (sub == "edit") == present
	s.changed()
	payload := s.storeInput(value)
	defer payload.Destroy()
	// @ unfold acc(s.Mem(), 1/4)
	c := s.cli(sub, cmdexec.Word("-p"), s.db.Path, s.path(e).word()).WithStdin(payload)
	res, err := runLow(ctx, s.db.Runner, c)
	// @ unfold c.Inv()
	if err != nil {
		// @ fold acc(s.Mem(), 1/4)
		return err
	}
	if !res.OK() {
		// @ fold acc(s.Mem(), 1/4)
		return fmt.Errorf("Unable to store KeePassXC entry: %s", s.path(e).word().ArgString())
	}
	// @ fold acc(s.Mem(), 1/4)
	return nil
}

// Remove deletes the entry when present; a failed delete is an error.
//
// @ requires ctx != nil
// @ preserves s.Mem()
// @ requires e.Valid()
// @ requires low(e) && low(s.DBPath()) && low(s.DBGroup()) && low(s.KeyFilePresent())
// @ requires s.KeyFilePresent() ==> low(s.KeyFilePath())
func (s *Session) Remove(ctx context.Context, e Entry) error {
	// @ openDupPkgInv
	present, err := s.Has(ctx, e)
	if err != nil || !present {
		return err
	}
	s.changed()
	// @ unfold acc(s.Mem(), 1/4)
	c := s.cli("rm", s.db.Path, s.path(e).word()).WithStdin(secret.Lines(s.pw))
	res, err := runLow(ctx, s.db.Runner, c)
	if err != nil || !res.OK() {
		// @ fold acc(s.Mem(), 1/4)
		return fmt.Errorf("Unable to remove KeePassXC entry: %s", s.path(e).word().ArgString())
	}
	// @ fold acc(s.Mem(), 1/4)
	return nil
}

// Get returns the entry's protected password; empty values are errors.
//
// @ requires ctx != nil
// @ preserves s.Mem()
// @ requires e.Valid()
// @ requires low(e) && low(s.DBPath()) && low(s.DBGroup()) && low(s.KeyFilePresent())
// @ requires s.KeyFilePresent() ==> low(s.KeyFilePath())
// @ ensures resSecret.Mem()
// @ ensures s.DBPath() == old(s.DBPath()) && s.DBGroup() == old(s.DBGroup()) && s.KeyFilePresent() == old(s.KeyFilePresent())
// @ ensures old(s.KeyFilePresent()) ==> s.KeyFilePath() == old(s.KeyFilePath())
func (s *Session) Get(ctx context.Context, e Entry) (resSecret secret.Secret, err error) {
	if err := s.refresh(ctx); err != nil {
		return secret.Empty(), err
	}
	// @ unfold acc(s.Mem(), 1/4)
	value, found := s.table.TablePassword(s.db.Group.s, e.Key())
	// @ declassify(found)
	if !found {
		value.Destroy()
		// @ fold acc(s.Mem(), 1/4)
		return secret.Empty(), fmt.Errorf("Unable to retrieve KeePassXC entry: %s", s.path(e).word().ArgString())
	}
	value = secret.TrimTrailingNewlines(value)
	if value.Empty() {
		resSecret, err = secret.Empty(), fmt.Errorf("KeePassXC returned an empty password for: %s", s.path(e).word().ArgString())
	} else {
		resSecret, err = value, nil
	}
	// @ fold acc(s.Mem(), 1/4)
	return resSecret, err
}

// GetOptional returns ok=false when the entry is absent.
//
// @ requires ctx != nil
// @ preserves s.Mem()
// @ requires e.Valid()
// @ requires low(e) && low(s.DBPath()) && low(s.DBGroup()) && low(s.KeyFilePresent())
// @ requires s.KeyFilePresent() ==> low(s.KeyFilePath())
// @ ensures resSecret.Mem()
func (s *Session) GetOptional(ctx context.Context, e Entry) (resSecret secret.Secret, ok bool, err error) {
	present, err := s.Has(ctx, e)
	if err != nil || !present {
		return secret.Empty(), false, err
	}
	v, err := s.Get(ctx, e)
	return v, err == nil, err
}
