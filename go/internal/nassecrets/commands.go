// +gobra

package nassecrets

import (
	"context"
	"errors"
	"os"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/TheDirepack/Nix-nas/go/internal/cmdexec"
	"github.com/TheDirepack/Nix-nas/go/internal/keepass"
	"github.com/TheDirepack/Nix-nas/go/internal/secret"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
	"github.com/TheDirepack/Nix-nas/go/internal/txn"
)

// Command is one nas-secrets subcommand; the set is closed.
type Command int

// Subcommands.
const (
	CmdInit Command = iota
	CmdAdoptAuthentikBootstrapStdin
	CmdActivate
	CmdActivateStdin
	CmdActivateSetupStdin
	CmdStatus
	CmdStop
	CmdSetAuthentikToken
	CmdSetAuthentikTokenStdin
	CmdSetAuthentikRuntimeStdin
	CmdRetireAuthentikBootstrapStdin
	CmdCheckAuthentikToken
	CmdShowNtfyPassword
	CmdShowStorageKey
	CmdShowStorageKeyStdin
	CmdShowAuthentikBootstrap
	CmdSetCloudSyncConfig
	CmdSetTailscaleAuthKey
	CmdSetNetbirdSetupKey
)

// Usage is the historical usage line.
const Usage = "Usage: nas-secrets {init|adopt-authentik-bootstrap-stdin|activate|activate-stdin|status|stop|set-authentik-token|set-authentik-token-stdin|set-authentik-runtime-stdin|retire-authentik-bootstrap-stdin|check-authentik-token|show-ntfy-password|show-storage-key|show-storage-key-stdin|show-authentik-bootstrap|set-cloud-sync-config|set-tailscale-auth-key|set-netbird-setup-key}"

// ParseCommand maps argv[1].
//
// @ ensures ok ==> CmdInit <= c && c <= CmdSetNetbirdSetupKey
// @ ensures ok ==> name == "init" || name == "adopt-authentik-bootstrap-stdin" || name == "activate" ||
// @ 	name == "activate-stdin" || name == "activate-stdin-report" || name == "activate-setup-stdin" || name == "status" ||
// @ 	name == "stop" || name == "set-authentik-token" || name == "set-authentik-token-stdin" ||
// @ 	name == "set-authentik-runtime-stdin" || name == "retire-authentik-bootstrap-stdin" || name == "check-authentik-token" ||
// @ 	name == "show-ntfy-password" || name == "show-storage-key" || name == "show-storage-key-stdin" ||
// @ 	name == "show-authentik-bootstrap" || name == "set-cloud-sync-config" ||
// @ 	name == "set-tailscale-auth-key" || name == "set-netbird-setup-key"
// @ ensures !ok ==> c == 0
// @ decreases
func ParseCommand(name string) (c Command, ok bool) {
	switch name {
	case "init":
		return CmdInit, true
	case "adopt-authentik-bootstrap-stdin":
		return CmdAdoptAuthentikBootstrapStdin, true
	case "activate":
		return CmdActivate, true
	case "activate-stdin":
		return CmdActivateStdin, true
	case "activate-stdin-report":
		return CmdActivateStdin, true
	case "activate-setup-stdin":
		return CmdActivateSetupStdin, true
	case "status":
		return CmdStatus, true
	case "stop":
		return CmdStop, true
	case "set-authentik-token":
		return CmdSetAuthentikToken, true
	case "set-authentik-token-stdin":
		return CmdSetAuthentikTokenStdin, true
	case "set-authentik-runtime-stdin":
		return CmdSetAuthentikRuntimeStdin, true
	case "retire-authentik-bootstrap-stdin":
		return CmdRetireAuthentikBootstrapStdin, true
	case "check-authentik-token":
		return CmdCheckAuthentikToken, true
	case "show-ntfy-password":
		return CmdShowNtfyPassword, true
	case "show-storage-key":
		return CmdShowStorageKey, true
	case "show-storage-key-stdin":
		return CmdShowStorageKeyStdin, true
	case "show-authentik-bootstrap":
		return CmdShowAuthentikBootstrap, true
	case "set-cloud-sync-config":
		return CmdSetCloudSyncConfig, true
	case "set-tailscale-auth-key":
		return CmdSetTailscaleAuthKey, true
	case "set-netbird-setup-key":
		return CmdSetNetbirdSetupKey, true
	}
	return 0, false
}

// Coordinated reports whether the command mutates appliance state and so
// must run under the operation coordinator.
//
// @ ensures !res == (c == CmdStatus || c == CmdCheckAuthentikToken || c == CmdShowNtfyPassword ||
// @ 	c == CmdShowStorageKey || c == CmdShowStorageKeyStdin || c == CmdShowAuthentikBootstrap)
// @ decreases
func (c Command) Coordinated() (res bool) {
	switch c {
	case CmdInit, CmdAdoptAuthentikBootstrapStdin, CmdActivate, CmdActivateStdin, CmdActivateSetupStdin, CmdStop,
		CmdSetAuthentikToken, CmdSetAuthentikTokenStdin, CmdSetAuthentikRuntimeStdin, CmdRetireAuthentikBootstrapStdin,
		CmdSetCloudSyncConfig, CmdSetTailscaleAuthKey, CmdSetNetbirdSetupKey:
		return true
	case CmdStatus, CmdCheckAuthentikToken, CmdShowNtfyPassword, CmdShowStorageKey, CmdShowStorageKeyStdin, CmdShowAuthentikBootstrap:
		return false
	}
	return true
}

// Run dispatches a parsed command.
//
// @ requires ctx != nil && acc(a.Inv(), _)
// @ preserves a.StdinMem()
func (a *App) Run(ctx context.Context, c Command) txn.Exit {
	var err error
	switch c {
	case CmdActivate:
		return a.Activate(ctx, RuntimeMode{}, FromTerminal)
	case CmdActivateStdin:
		return a.Activate(ctx, RuntimeMode{}, FromStdin)
	case CmdActivateSetupStdin:
		return a.Activate(ctx, SetupMode{}, FromStdin)
	case CmdInit:
		err = a.cmdInit(ctx)
	case CmdAdoptAuthentikBootstrapStdin:
		err = a.cmdAdopt(ctx)
	case CmdStatus:
		err = a.cmdStatus(ctx)
	case CmdStop:
		err = a.cmdStop(ctx)
	case CmdSetAuthentikToken:
		err = a.cmdSetToken(ctx, FromTerminal)
	case CmdSetAuthentikTokenStdin:
		err = a.cmdSetToken(ctx, FromStdin)
	case CmdSetAuthentikRuntimeStdin:
		err = a.cmdSetRuntime(ctx)
	case CmdSetCloudSyncConfig:
		err = a.cmdStoreLine(ctx, keepass.CloudSyncConfig, cloudSyncLabel, "Output of base64 -w0 rclone.conf: ")
	case CmdSetTailscaleAuthKey:
		err = a.cmdStoreLine(ctx, keepass.TailscaleAuthKey, tailscaleLabel, "Tailscale auth key: ")
	case CmdSetNetbirdSetupKey:
		err = a.cmdStoreLine(ctx, keepass.NetbirdSetupKey, netbirdLabel, "NetBird setup key: ")
	case CmdRetireAuthentikBootstrapStdin:
		err = a.cmdRetire(ctx)
	case CmdCheckAuthentikToken:
		err = a.cmdCheckToken(ctx)
	case CmdShowNtfyPassword:
		err = a.cmdShow(ctx, FromTerminal, keepass.NtfyAdminPassword, secret.Lit(""), secret.Lit("\n"))
	case CmdShowStorageKey:
		err = a.cmdShow(ctx, FromTerminal, keepass.StorageKey, secret.Lit(""), secret.Lit(""))
		if err == nil {
			// @ unfold acc(a.Inv(), _)
			_, _ = a.Err.Write([]byte("\n"))
		}
	case CmdShowStorageKeyStdin:
		err = a.cmdShowStorageStdin(ctx)
	case CmdShowAuthentikBootstrap:
		err = a.cmdShow(ctx, FromTerminal, keepass.AuthentikBootstrapPassword, secret.Lit("Username: akadmin\nPassword: "), secret.Lit("\n"))
	}
	if err != nil {
		return a.report(ctx, err)
	}
	return ExitOK
}

// @ requires sess != nil && sess.Mem() && lock != nil
func release(sess *keepass.Session, lock *os.File) {
	sess.Close()
	_ = lock.Close()
}

// @ requires lock != nil
func closeLock(lock *os.File) { _ = lock.Close() }

// @ requires ctx != nil && acc(a.Inv(), _) && (src == FromTerminal || src == FromStdin)
// @ preserves a.StdinMem()
// @ ensures err == nil ==> lock != nil && sess != nil && sess.Mem()
func (a *App) locked(ctx context.Context, src PasswordSource, group bool) (lock *os.File, sess *keepass.Session, err error) {
	var noSess *keepass.Session
	lock, err = a.lock()
	if err != nil {
		return nil, noSess, err
	}
	sess, err = a.unlock(ctx, src)
	if err != nil {
		_ = lock.Close()
		return nil, noSess, err
	}
	if group {
		if err := sess.EnsureGroup(ctx); err != nil {
			sess.Close()
			_ = lock.Close()
			return nil, noSess, formatFail(err)
		}
	}
	return lock, sess, nil
}

// @ requires ctx != nil && acc(a.Inv(), _) && s != nil && e.Valid() && n > 0
// @ preserves acc(s.Mem(), 1/2)
func (a *App) storeRandomIfMissing(ctx context.Context, s *keepass.Session, e keepass.Entry, label string, n int) error {
	has, err := s.Has(ctx, e)
	if err != nil {
		return formatFail(err)
	}
	if has {
		a.say("KeePassXC item already exists: %s", label)
		return nil
	}
	v, err := secret.RandomHex(n)
	if err != nil {
		return formatFail(err)
	}
	defer v.Secret().Destroy()
	if err := s.Store(ctx, e, v); err != nil {
		return formatFail(err)
	}
	a.say("Created KeePassXC item: %s", label)
	return nil
}

// @ requires ctx != nil && acc(a.Inv(), _) && s != nil && e.Valid() && n > 0
// @ preserves acc(s.Mem(), 1/2)
func (a *App) storeRandomIfEnabled(ctx context.Context, s *keepass.Session, on bool, e keepass.Entry, label string, n int) error {
	if !on {
		return nil
	}
	return a.storeRandomIfMissing(ctx, s, e, label, n)
}

// initAuthority creates the keys that identity and storage are built on. They
// are valid only before setup uses them.
//
// @ requires ctx != nil && acc(a.Inv(), _) && s != nil
// @ preserves acc(s.Mem(), 1/2)
func (a *App) initAuthority(ctx context.Context, s *keepass.Session) error {
	if err := a.storeRandomIfMissing(ctx, s, keepass.AuthentikSecretKey, "Authentik secret key", 64); err != nil {
		return err
	}
	if err := a.storeRandomIfMissing(ctx, s, keepass.AuthentikBootstrapToken, "Authentik bootstrap token", 32); err != nil {
		return err
	}
	has, err := s.Has(ctx, keepass.AuthentikAPIToken)
	if err != nil {
		return formatFail(err)
	}
	if !has {
		token, err := s.Get(ctx, keepass.AuthentikBootstrapToken)
		if err != nil {
			return formatFail(err)
		}
		value, err := secret.NewOpaque(token, "Authentik bootstrap token")
		if err != nil {
			token.Destroy()
			return formatFail(err)
		}
		err = s.Store(ctx, keepass.AuthentikAPIToken, value)
		token.Destroy()
		if err != nil {
			return formatFail(err)
		}
		a.say("Created KeePassXC item: Authentik NAS API token (initially the bootstrap token)")
	}
	if err := a.storeRandomIfMissing(ctx, s, keepass.AuthentikBootstrapPassword, "Authentik bootstrap administrator password", 24); err != nil {
		return err
	}
	return a.storeRandomIfMissing(ctx, s, keepass.StorageKey, "storage encryption key", 32)
}

// createApplicationSecrets makes the missing secrets of the enabled
// applications, so an application enabled after setup needs no separate step.
//
// @ requires ctx != nil && acc(a.Inv(), _) && s != nil
// @ preserves acc(s.Mem(), 1/2)
func (a *App) createApplicationSecrets(ctx context.Context, s *keepass.Session) error {
	// @ unfold acc(a.Inv(), _)
	f := a.S.Features
	if err := a.storeRandomIfEnabled(ctx, s, f.Observability && f.Grafana, keepass.GrafanaSecretKey, "Grafana signing and data-source secret key", 32); err != nil {
		return err
	}
	if err := a.storeRandomIfEnabled(ctx, s, f.Ntfy, keepass.NtfyAdminPassword, "ntfy administrator password", 24); err != nil {
		return err
	}
	if err := a.storeRandomIfEnabled(ctx, s, f.Ntfy, keepass.NtfyAlertTopic, "ntfy private alert topic", 16); err != nil {
		return err
	}
	if err := a.storeRandomIfEnabled(ctx, s, f.NutWeb, keepass.NutWebguiServerKey, "NUT Web GUI session signing key", 32); err != nil {
		return err
	}
	if err := a.storeRandomIfMissing(ctx, s, keepass.ApplicationSignInKey, "Key of the application sign-ins", 32); err != nil {
		return err
	}
	if err := a.storeRandomIfEnabled(ctx, s, f.Vaultwarden, keepass.VaultwardenAdmin, "Vaultwarden admin token", 32); err != nil {
		return err
	}
	return a.storeRandomIfEnabled(ctx, s, f.Backup, keepass.BackupSecretsKey, "Key of the database with the backup secrets", 32)
}

// @ requires ctx != nil && acc(a.Inv(), _)
// @ preserves a.StdinMem()
func (a *App) cmdInit(ctx context.Context) error {
	lock, s, err := a.locked(ctx, FromTerminal, true)
	if err != nil {
		return err
	}
	defer release(s, lock)
	// @ unfold acc(a.Inv(), _)
	if a.rootTest(ctx, "-e", a.S.SetupState) {
		// Setup retired the bootstrap account, and a new key opens no dataset.
		a.say("Setup is complete: only missing application secrets are created. Restore the matching KeePassXC database if an Authentik entry or the storage key is missing.")
	} else if err := a.initAuthority(ctx, s); err != nil {
		return err
	}
	if err := a.storeRandomIfMissing(ctx, s, keepass.StateBundleSigningKey, "NAS state bundle HMAC signing key", 32); err != nil {
		return err
	}
	if err := a.createApplicationSecrets(ctx, s); err != nil {
		return err
	}
	a.say("\nSecret initialization complete. Human identity and access policy remain in Authentik.\nRun: nas-secrets activate")
	return nil
}

// @ requires ctx != nil && acc(a.Inv(), _)
// @ preserves a.StdinMem()
func (a *App) cmdAdopt(ctx context.Context) error {
	lock, s, err := a.locked(ctx, FromStdin, true)
	if err != nil {
		return err
	}
	defer release(s, lock)
	rawKey, err := a.readStdinLine("Authentik bootstrap secret key")
	if err != nil {
		return err
	}
	defer rawKey.Destroy()
	rawToken, err := a.readStdinLine("Authentik bootstrap token")
	if err != nil {
		return err
	}
	defer rawToken.Destroy()
	rawPassword, err := a.readStdinLine("Authentik bootstrap password")
	if err != nil {
		return err
	}
	defer rawPassword.Destroy()
	if err := a.expectEOF("adopting Authentik bootstrap authority"); err != nil {
		return err
	}
	key, err := secret.NewHexKey(rawKey, 128, "Authentik bootstrap secret key")
	if err != nil {
		return formatFail(err)
	}
	token, err := secret.NewHexKey(rawToken, 64, "Authentik bootstrap token")
	if err != nil {
		return formatFail(err)
	}
	password, err := secret.NewHexKey(rawPassword, 48, "Authentik bootstrap password")
	if err != nil {
		return formatFail(err)
	}
	steps := []struct {
		e keepass.Entry
		v secret.Holder
	}{
		{keepass.AuthentikSecretKey, key},
		{keepass.AuthentikBootstrapToken, token},
		{keepass.AuthentikAPIToken, token},
		{keepass.AuthentikBootstrapPassword, password},
	}
	// @ invariant ctx != nil && acc(a.Inv(), _) && a.StdinMem() && s != nil && s.Mem()
	// @ invariant rawKey.Mem() && rawToken.Mem() && rawPassword.Mem()
	// @ invariant forall i int :: { &steps[i] } 0 <= i && i < len(steps) ==> acc(&steps[i], _) && steps[i].e.Valid() && steps[i].v != nil && (steps[i].v.Inner() == rawKey || steps[i].v.Inner() == rawToken || steps[i].v.Inner() == rawPassword)
	for _, step := range steps {
		if err := s.Store(ctx, step.e, step.v); err != nil {
			return formatFail(err)
		}
	}
	a.say("Adopted the running first-boot Authentik authority.")
	return nil
}

// @ requires ctx != nil && acc(a.Inv(), _)
func (a *App) showActive(ctx context.Context, unit syspath.Unit) {
	// @ unfold acc(a.Inv(), _)
	result, err := a.R.Run(ctx, cmdexec.New(cmdexec.Systemctl, cmdexec.Word("is-active"), unit).Stdout(cmdexec.Capture))
	state := "unknown"
	if err == nil && len(result.Stdout) != 0 {
		state = strings.TrimSpace(string(result.Stdout))
	}
	a.say("%s: %s", unit.String(), state)
}

// @ requires ctx != nil && acc(a.Inv(), _)
func (a *App) cmdStatus(ctx context.Context) error {
	// @ unfold acc(a.Inv(), _)
	database := a.S.Database.String()
	info, err := os.Stat(database)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fail(ExitFailure, "Unable to inspect KeePassXC database: %v", err)
	}
	if err == nil && !info.Mode().IsRegular() {
		return fail(ExitFailure, "KeePassXC database is not a regular file: %s", database)
	}
	if info != nil {
		file, err := os.OpenFile(database, os.O_RDONLY|unix.O_NONBLOCK, 0) // #nosec G304 G703 -- configured database, opened only to check access
		if err != nil {
			return fail(ExitFailure, "Unable to read KeePassXC database: %v", err)
		}
		_ = file.Close()
	}
	if isRegularFile(a.S.SecretRoot.Join(syspath.MustName("ready")).String()) {
		a.say("Runtime secrets: active")
	} else {
		a.say("Runtime secrets: inactive")
	}
	if info != nil {
		a.say("KeePassXC database: configured")
	} else {
		a.say("KeePassXC database: missing")
	}
	a.showActive(ctx, unitAuthentik)
	a.showActive(ctx, syspath.MustUnit("nas-identity-sync.timer"))
	if _, err := os.Stat(a.S.SecretRoot.Join(syspath.MustName("authentik-token-warning")).String()); err == nil {
		a.say("Authentik API token: WARNING — bootstrap token still in use")
	} else {
		a.say("Authentik API token: scoped-token warning not present")
	}
	return nil
}

// stopProtectedTarget stops the protected target and waits for every
// ConsistsOf member; it mirrors the stop half of the secret transaction so a
// stopped appliance never leaves a consumer running over the secrets.
//
// @ requires ctx != nil && acc(a.Inv(), _)
func (a *App) stopProtectedTarget(ctx context.Context) error {
	// @ unfold acc(a.Inv(), _)
	// @ fold txn.PrivilegedSystemd{Runner: a.R}.Mem()
	_, err := txn.StopProtectedTarget(ctx, txn.PrivilegedSystemd{Runner: a.R}, a.S.ProtectedTarget, a.Err)
	// @ unfold acc(txn.PrivilegedSystemd{Runner: a.R}.Mem(), _)
	// @ fold acc(a.Inv(), _)
	return err
}

// @ requires ctx != nil && acc(a.Inv(), _)
func (a *App) cmdStop(ctx context.Context) error {
	lock, err := a.lock()
	if err != nil {
		return err
	}
	defer closeLock(lock)
	// @ unfold acc(a.Inv(), _)
	// Path-triggered Caddy selection must see the locked state before
	// stopping units can publish changes that trigger reconciliation.
	if err := a.removeFile(ctx, a.S.SecretRoot.Join(syspath.MustName("ready"))); err != nil {
		return err
	}
	if err := a.stopProtectedTarget(ctx); err != nil {
		return err
	}
	if err := a.txnFS().RemoveAll(ctx, a.S.SecretRoot); err != nil {
		return err
	}
	kept, err := a.sweepRuntime(ctx)
	if err != nil {
		return err
	}
	if kept {
		a.say("Protected services stopped and live runtime secrets removed, but the recovery trees named above still hold secrets. KeePassXC was not modified.")
	} else {
		a.say("Protected services stopped and runtime secrets removed. KeePassXC was not modified.")
	}
	// Sign-in and /unlock/ are the browser's only way back, as after a reboot.
	if a.rootTest(ctx, "-e", a.S.SetupState) &&
		!a.systemctl(ctx, unitArgs("start", []string{"--no-block"}, unitAuthentikWorker, unitAuthentik, unitOutpost, unitCaddy)...) {
		a.warn("The sign-in page did not start; unlock with nas-secrets activate.")
	}
	return nil
}

// @ requires ctx != nil && acc(a.Inv(), _)
// @ preserves a.StdinMem()
func (a *App) cmdCheckToken(ctx context.Context) error {
	lock, s, err := a.locked(ctx, FromTerminal, false)
	if err != nil {
		return err
	}
	defer release(s, lock)
	api, err := s.Get(ctx, keepass.AuthentikAPIToken)
	if err != nil {
		return formatFail(err)
	}
	defer api.Destroy()
	has, err := s.Has(ctx, keepass.AuthentikBootstrapToken)
	if err != nil {
		return formatFail(err)
	}
	if !has {
		a.say("Authentik bootstrap token is retired; runtime API token is separate.")
		return nil
	}
	bootstrap, err := s.Get(ctx, keepass.AuthentikBootstrapToken)
	if err != nil {
		return formatFail(err)
	}
	defer bootstrap.Destroy()
	if bootstrap.Equal(api) {
		return fail(ExitFailure, "WARNING: Authentik runtime API token is still the bootstrap token.")
	}
	a.say("Authentik runtime API token differs from the bootstrap token.")
	return nil
}

// @ requires acc(a.Inv(), _) && (src == FromTerminal || src == FromStdin)
// @ preserves a.StdinMem()
// @ ensures err == nil ==> res.Inner().Mem()
func (a *App) readToken(src PasswordSource, label, what string) (res secret.APIToken, err error) {
	// @ unfold acc(a.Inv(), _)
	var raw secret.Secret
	// @ unfold a.StdinMem()
	switch src {
	case FromTerminal:
		raw, err = a.In.Prompt("Authentik API token: ")
	case FromStdin:
		raw, err = a.In.Line()
	}
	// @ fold a.StdinMem()
	if err != nil && !errors.Is(err, secret.LineEmpty) {
		return secret.APIToken{}, fail(ExitFailure, "Unable to read the %s from standard input.", what)
	}
	t, terr := secret.NewAPIToken(raw, label)
	if terr != nil {
		raw.Destroy()
		return secret.APIToken{}, formatFail(terr)
	}
	return t, nil
}

// @ requires ctx != nil && acc(a.Inv(), _) && (src == FromTerminal || src == FromStdin)
// @ preserves a.StdinMem()
func (a *App) cmdSetToken(ctx context.Context, src PasswordSource) error {
	lock, s, err := a.locked(ctx, src, true)
	if err != nil {
		return err
	}
	defer release(s, lock)
	token, err := a.readToken(src, "Authentik API token", "Authentik API token")
	if err != nil {
		return err
	}
	defer token.Secret().Destroy()
	if src == FromStdin {
		if err := a.expectEOF("setting the Authentik API token"); err != nil {
			return err
		}
	}
	if err := s.Store(ctx, keepass.AuthentikAPIToken, token); err != nil {
		return formatFail(err)
	}
	if src == FromStdin {
		a.say("Authentik API token stored.")
	} else {
		a.say("Authentik API token stored. Run nas-secrets activate to stage it.")
	}
	return nil
}

// cmdStoreLine asks for a secret that another service issued to the operator and
// stores it as the one line that an entry holds.
//
// @ requires ctx != nil && acc(a.Inv(), _) && e.Valid()
// @ preserves a.StdinMem()
func (a *App) cmdStoreLine(ctx context.Context, e keepass.Entry, label, prompt string) error {
	lock, s, err := a.locked(ctx, FromTerminal, true)
	if err != nil {
		return err
	}
	defer release(s, lock)
	// @ unfold acc(a.Inv(), _)
	// @ unfold a.StdinMem()
	raw, err := a.In.Prompt(prompt)
	// @ fold a.StdinMem()
	defer raw.Destroy()
	if err != nil {
		return fail(ExitFailure, "Unable to read the %s.", label)
	}
	line, err := secret.NewAtom(raw, label, 1, secret.MaxLineRunes)
	if err != nil {
		return formatFail(err)
	}
	if err := s.Store(ctx, e, line); err != nil {
		return formatFail(err)
	}
	a.say("The " + label + " is stored. Run nas-secrets activate to stage it.")
	return nil
}

// @ requires ctx != nil && acc(a.Inv(), _)
// @ preserves a.StdinMem()
func (a *App) cmdSetRuntime(ctx context.Context) error {
	lock, s, err := a.locked(ctx, FromStdin, true)
	if err != nil {
		return err
	}
	defer release(s, lock)
	token, err := a.readToken(FromStdin, "Authentik API token", "Authentik API token")
	if err != nil {
		return err
	}
	defer token.Secret().Destroy()
	outpost, err := a.readToken(FromStdin, "Authentik outpost token", "Authentik outpost token")
	if err != nil {
		return err
	}
	defer outpost.Secret().Destroy()
	if err := a.expectEOF("setting the Authentik runtime tokens"); err != nil {
		return err
	}
	if err := s.Store(ctx, keepass.AuthentikOutpostToken, outpost); err != nil {
		return formatFail(err)
	}
	if err := s.Store(ctx, keepass.AuthentikAPIToken, token); err != nil {
		return formatFail(err)
	}
	a.say("Authentik runtime tokens stored.")
	return nil
}

// @ requires ctx != nil && acc(a.Inv(), _)
// @ preserves a.StdinMem()
func (a *App) cmdRetire(ctx context.Context) error {
	lock, s, err := a.locked(ctx, FromStdin, false)
	if err != nil {
		return err
	}
	defer release(s, lock)
	entries := []keepass.Entry{keepass.AuthentikBootstrapToken, keepass.AuthentikBootstrapPassword}
	// @ invariant ctx != nil && acc(a.Inv(), _) && a.StdinMem() && s != nil && s.Mem()
	// @ invariant forall i int :: { &entries[i] } 0 <= i && i < len(entries) ==> acc(&entries[i], _) && entries[i].Valid()
	for _, e := range entries {
		if err := s.Remove(ctx, e); err != nil {
			return formatFail(err)
		}
	}
	a.say("Authentik bootstrap credentials removed. Run nas-secrets activate to remove runtime artifacts.")
	return nil
}

// @ requires ctx != nil && acc(a.Inv(), _) && (src == FromTerminal || src == FromStdin) && e.Valid()
// @ preserves a.StdinMem()
func (a *App) cmdShow(ctx context.Context, src PasswordSource, e keepass.Entry, prefix, suffix secret.Lit) error {
	s, err := a.unlock(ctx, src)
	if err != nil {
		return err
	}
	defer s.Close()
	v, err := s.Get(ctx, e)
	if err != nil {
		return formatFail(err)
	}
	defer v.Destroy()
	o, err := secret.NewOpaque(v, e.Key())
	if err != nil {
		return formatFail(err)
	}
	return secret.DiscloseToStdout(prefix, o, suffix)
}

// @ requires ctx != nil && acc(a.Inv(), _)
// @ preserves a.StdinMem()
func (a *App) cmdShowStorageStdin(ctx context.Context) error {
	v, err := a.readStorageKey(ctx, FromStdin)
	if err != nil {
		return err
	}
	defer v.Destroy()
	o, err := secret.NewOpaque(v, "storage-key")
	if err != nil {
		return formatFail(err)
	}
	return secret.DiscloseToStdout(secret.Lit(""), o, secret.Lit(""))
}

// ReadStorageKey returns the managed key for consumers that do not disclose it.
//
// @ requires ctx != nil && acc(a.Inv(), _) && (src == FromTerminal || src == FromStdin)
// @ preserves a.StdinMem()
// @ ensures err == nil ==> res.Inner().Mem()
func (a *App) ReadStorageKey(ctx context.Context, src PasswordSource) (res secret.HexKey, err error) {
	v, err := a.readStorageKey(ctx, src)
	if err != nil {
		return secret.HexKey{}, err
	}
	key, err := secret.NewHexKey(v, 64, "storage key")
	if err != nil {
		v.Destroy()
		return secret.HexKey{}, formatFail(err)
	}
	return key, nil
}

// @ requires ctx != nil && acc(a.Inv(), _) && (src == FromTerminal || src == FromStdin)
// @ preserves a.StdinMem()
// @ ensures err == nil ==> res.Mem()
func (a *App) readStorageKey(ctx context.Context, src PasswordSource) (res secret.Secret, err error) {
	s, err := a.unlock(ctx, src)
	if err != nil {
		return secret.Secret{}, err
	}
	defer s.Close()
	if src == FromStdin {
		if err := a.expectEOF("showing the storage key"); err != nil {
			return secret.Secret{}, err
		}
	}
	v, err := s.Get(ctx, keepass.StorageKey)
	if err != nil {
		return secret.Secret{}, formatFail(err)
	}
	return v, nil
}
