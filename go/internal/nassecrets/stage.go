// +gobra

package nassecrets

import (
	"context"

	"github.com/TheDirepack/Nix-nas/go/internal/keepass"
	"github.com/TheDirepack/Nix-nas/go/internal/secret"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

// staged is one file in the user-private staging directory and its
// root-owned destination.
type staged struct {
	dir, name    string
	owner, group syspath.Account
}

/*@
ghost
opaque
decreases
pure func inTable(f staged) bool {
	return (f.dir == "authentik" && f.name == "environment" && f.owner == accAuthentik && f.group == accAuthentik) ||
		(f.dir == "authentik" && (f.name == "api-token" || f.name == "outpost-token" || f.name == "bootstrap-token") && f.owner == accRoot && f.group == accRoot) ||
		(f.dir == "state" && f.name == "bundle-signing-key" && f.owner == accRoot && f.group == accRoot) ||
		(f.dir == "" && f.name == "authentik-token-warning" && f.owner == accRoot && f.group == accRoot) ||
		(f.dir == "observability" && f.name == "grafana-secret-key" && f.owner == accGrafana && f.group == accGrafana) ||
		(f.dir == "observability" && f.name == "ntfy-environment" && f.owner == accRoot && f.group == accRoot) ||
		(f.dir == "observability" && (f.name == "ntfy-topic" || f.name == "ntfy-admin-password") && f.owner == accObservability && f.group == accObservability) ||
		(f.dir == "power" && f.name == "nut-webgui-server-key" && f.owner == accRoot && f.group == accRoot) ||
		(f.dir == "zfs" && f.name == "dataset-key" && f.owner == accRoot && f.group == accRoot) ||
		(f.dir == "backup" && f.name == "secrets-key" && f.owner == accRoot && f.group == accRoot) ||
		(f.dir == "sign-in" && f.name == "key" && f.owner == accRoot && f.group == accRoot) ||
		(f.dir == "vaultwarden" && f.name == "environment" && f.owner == accRoot && f.group == accRoot) ||
		(f.dir == "cloud-sync" && f.name == "rclone-config" && f.owner == accRoot && f.group == accRoot) ||
		(f.dir == "remote-access" && (f.name == "tailscale-auth-key" || f.name == "netbird-setup-key") && f.owner == accRoot && f.group == accRoot)
}

ghost
decreases
pure func validHolder(name string, h secret.Holder) bool {
	return h != nil &&
		((name == "environment" || name == "ntfy-environment") ==> typeOf(h) == type[secret.Secret]) &&
		(!(name == "environment" || name == "ntfy-environment") ==>
			(typeOf(h) == type[secret.HexKey] || typeOf(h) == type[secret.Atom] ||
				typeOf(h) == type[secret.NtfyTopic] || typeOf(h) == type[secret.Opaque]))
}
@*/

// @ requires h != nil && h.Inner().Mem()
// @ preserves v.heldMem()
// @ ensures h.Inner() elem v.heldSecrets()
// @ ensures forall s secret.Secret :: { s elem old(v.heldSecrets()) } s elem old(v.heldSecrets()) ==> s elem v.heldSecrets()
// @ decreases
func (v *activation) keep(h secret.Holder) {
	// @ unfold v.heldMem()
	// @ ghost prev := seq(v.held)
	// @ secret.ExtendHolderSecrets(prev, h)
	v.held = append( /*@ perm(1/2), @*/ v.held, h)
	// @ assert seq(v.held) == prev ++ seq[secret.Holder]{ h }
	// @ fold v.heldMem()
}

// stage writes a validated secret into the private staging tree.
//
// @ requires acc(v.ro(), _)
// @ requires inTable(staged{dir: dir, name: name, owner: owner, group: group}) && validHolder(name, h)
// @ preserves acc(v.heldMem(), 1/16) && v.filesMem()
// @ requires h != nil && h.Inner() elem v.heldSecrets()
func (v *activation) stage(dir, name string, h secret.Holder, owner, group syspath.Account) error {
	// @ unfold acc(v.ro(), _)
	// @ unfold acc(v.heldMem(), 1/16)
	err := secret.WriteNewPrivateFile(v.local, dir+"/"+name, h)
	// @ fold acc(v.heldMem(), 1/16)
	if err != nil {
		return fail(ExitFailure, "Unable to stage %s/%s: %v", dir, name, err)
	}
	entry := &staged{dir: dir, name: name, owner: owner, group: group}
	// @ assert inTable(*entry)
	// @ unfold v.filesMem()
	// @ ghost prev := seq(v.files)
	v.files = append( /*@ perm(1/2), @*/ v.files, entry)
	// @ assert seq(v.files) == prev ++ seq[*staged]{ entry }
	// @ fold v.filesMem()
	return nil
}

// @ requires ctx != nil && e.Valid()
// @ preserves acc(v.ro(), _) && v.heldMem() && acc(v.session().Mem(), 1/2)
// @ ensures err == nil ==> res elem v.heldSecrets()
// @ ensures forall x secret.Secret :: { x elem old(v.heldSecrets()) } x elem old(v.heldSecrets()) ==> x elem v.heldSecrets()
func (v *activation) fetch(ctx context.Context, e keepass.Entry) (res secret.Secret, err error) {
	// @ unfold acc(v.ro(), _)
	s, err := v.sess.Get(ctx, e)
	if err != nil {
		return secret.Secret{}, fail(ExitFailure, "%s", err)
	}
	v.keep(s)
	return s, nil
}

// @ requires ctx != nil && e.Valid()
// @ preserves acc(v.ro(), _) && v.heldMem() && acc(v.session().Mem(), 1/2)
// @ ensures err == nil ==> res elem v.heldSecrets()
// @ ensures forall x secret.Secret :: { x elem old(v.heldSecrets()) } x elem old(v.heldSecrets()) ==> x elem v.heldSecrets()
func (v *activation) optional(ctx context.Context, e keepass.Entry) (res secret.Secret, ok bool, err error) {
	// @ unfold acc(v.ro(), _)
	s, ok, err := v.sess.GetOptional(ctx, e)
	if err != nil {
		return secret.Secret{}, false, fail(ExitFailure, "%s", err)
	}
	v.keep(s)
	return s, ok, nil
}

// @ requires ctx != nil
// @ preserves acc(v.ro(), _) && v.heldMem() && v.postMem() && acc(v.session().Mem(), 1/2)
func (v *activation) initStagingDirs(ctx context.Context) error {
	// @ unfold acc(v.ro(), _)
	a := v.a
	dirs := []string{"authentik", "vaultwarden", "zfs", "observability", "power", "state", "cloud-sync", "remote-access", "backup", "sign-in"}
	// @ invariant acc(v.ro(), _) && v.heldMem() && v.postMem() && acc(v.session().Mem(), 1/2)
	// @ invariant acc(&v.local, _) && v.local != nil
	// @ invariant forall i int :: { &dirs[i] } 0 <= i && i < len(dirs) ==> acc(&dirs[i])
	for _, d := range dirs {
		if err := v.local.Mkdir(d, 0o700); err != nil {
			return fail(ExitFailure, "Unable to create staging directory %s: %v", d, err)
		}
	}
	// @ unfold v.postMem()
	if rm, ok := v.mode.(RuntimeMode); ok {
		v.post = a.detectPostSetup(ctx, rm)
	}
	// @ fold v.postMem()
	// @ unfold acc(v.postMem(), 1/2)
	post := v.post
	// @ fold acc(v.postMem(), 1/2)
	if post != nil {
		if err := v.rotateBootKey(ctx, post); err != nil {
			return err
		}
	}
	return nil
}

// @ requires ctx != nil
// @ preserves acc(v.ro(), _) && v.heldMem() && v.filesMem() && acc(v.session().Mem(), 1/2)
// @ ensures forall x secret.Secret :: { x elem old(v.heldSecrets()) } x elem old(v.heldSecrets()) ==> x elem v.heldSecrets()
func (v *activation) prepareStateKey(ctx context.Context) error {
	rawState, err := v.fetch(ctx, keepass.StateBundleSigningKey)
	if err != nil {
		return err
	}
	// @ unfold acc(v.heldMem(), 1/8)
	stateKey, err := secret.NewHexKey(rawState, 64, "State bundle signing key")
	// @ fold acc(v.heldMem(), 1/8)
	if err != nil {
		return formatFail(err)
	}
	// @ assert reveal inTable(staged{dir: "state", name: "bundle-signing-key", owner: accRoot, group: accRoot})
	return v.stage("state", "bundle-signing-key", stateKey, accRoot, accRoot)
}

// @ preserves acc(v.ro(), _) && v.filesMem()
func (v *activation) stageTokenWarning() error {
	// @ unfold acc(v.ro(), _)
	warning := secret.Join(secret.Lit("The Authentik runtime API token is still the bootstrap token. Create a scoped service-account token, store it with `nas-secrets set-authentik-token`, and activate secrets again.\n"))
	if err := secret.WriteNewPrivateFile(v.local, "authentik-token-warning", warning); err != nil {
		return fail(ExitFailure, "Unable to stage the token warning: %v", err)
	}
	entry := &staged{dir: "", name: "authentik-token-warning", owner: accRoot, group: accRoot}
	// @ assert reveal inTable(*entry)
	// @ unfold v.filesMem()
	// @ ghost prev := seq(v.files)
	v.files = append( /*@ perm(1/2), @*/ v.files, entry)
	// @ assert seq(v.files) == prev ++ seq[*staged]{ entry }
	// @ fold v.filesMem()
	v.a.warn("WARNING: Authentik runtime API token is still the bootstrap token.")
	return nil
}

type authentikRaw struct {
	key, bootToken, bootPassword, api, outpost secret.Secret
	hasBootToken, hasBootPassword, hasOutpost  bool
}

type authentikSecrets struct {
	key, bootToken secret.HexKey
	api, outpost   secret.Atom
	bootPassword   secret.Atom
}

// @ requires ctx != nil
// @ preserves acc(v.ro(), _) && v.heldMem() && acc(v.session().Mem(), 1/2)
// @ ensures err == nil ==> raw.key elem v.heldSecrets() && raw.bootToken elem v.heldSecrets() && raw.bootPassword elem v.heldSecrets() && raw.api elem v.heldSecrets() && raw.outpost elem v.heldSecrets()
func (v *activation) fetchAuthentik(ctx context.Context) (raw authentikRaw, err error) {
	raw.key, err = v.fetch(ctx, keepass.AuthentikSecretKey)
	if err != nil {
		return authentikRaw{}, err
	}
	raw.bootToken, raw.hasBootToken, err = v.optional(ctx, keepass.AuthentikBootstrapToken)
	if err != nil {
		return authentikRaw{}, err
	}
	raw.bootPassword, raw.hasBootPassword, err = v.optional(ctx, keepass.AuthentikBootstrapPassword)
	if err != nil {
		return authentikRaw{}, err
	}
	raw.api, err = v.fetch(ctx, keepass.AuthentikAPIToken)
	if err != nil {
		return authentikRaw{}, err
	}
	raw.outpost, raw.hasOutpost, err = v.optional(ctx, keepass.AuthentikOutpostToken)
	if err != nil {
		return authentikRaw{}, err
	}
	return raw, nil
}

// @ preserves acc(v.heldMem(), 1/16)
// @ requires raw.key elem v.heldSecrets() && raw.bootToken elem v.heldSecrets() && raw.bootPassword elem v.heldSecrets() && raw.api elem v.heldSecrets() && raw.outpost elem v.heldSecrets()
// @ ensures err == nil ==> res.key.Inner() == raw.key && res.api.Inner() == raw.api
// @ ensures err == nil && raw.hasOutpost ==> res.outpost.Inner() == raw.outpost
// @ ensures err == nil && (raw.hasBootToken || raw.hasBootPassword) ==> res.bootToken.Inner() == raw.bootToken && res.bootPassword.Inner() == raw.bootPassword
func (v *activation) validateAuthentik(raw authentikRaw) (res authentikSecrets, err error) {
	// @ unfold acc(v.heldMem(), 1/16)
	res.key, err = secret.NewHexKey(raw.key, 128, "Authentik secret key")
	if err != nil {
		// @ fold acc(v.heldMem(), 1/16)
		return authentikSecrets{}, formatFail(err)
	}
	res.api, err = secret.NewAtom(raw.api, "Authentik API token", 20, 4096)
	if err != nil {
		// @ fold acc(v.heldMem(), 1/16)
		return authentikSecrets{}, formatFail(err)
	}
	if raw.hasOutpost {
		if res.outpost, err = secret.NewAtom(raw.outpost, "Authentik outpost token", 20, 4096); err != nil {
			// @ fold acc(v.heldMem(), 1/16)
			return authentikSecrets{}, formatFail(err)
		}
	}
	if raw.hasBootToken || raw.hasBootPassword {
		if res.bootToken, err = secret.NewHexKey(raw.bootToken, 64, "Authentik bootstrap token"); err != nil {
			// @ fold acc(v.heldMem(), 1/16)
			return authentikSecrets{}, formatFail(err)
		}
		if res.bootPassword, err = secret.NewAtom(raw.bootPassword, "Authentik bootstrap password", 20, 4096); err != nil {
			// @ fold acc(v.heldMem(), 1/16)
			return authentikSecrets{}, formatFail(err)
		}
	}
	// @ fold acc(v.heldMem(), 1/16)
	return res, nil
}

// @ requires acc(v.ro(), _)
// @ preserves acc(v.heldMem(), 1/16)
// @ requires key.Inner() elem v.heldSecrets()
// @ requires hasBootToken ==> bootToken.Inner() elem v.heldSecrets() && bootPassword.Inner() elem v.heldSecrets()
// @ ensures res.Mem()
func (v *activation) buildAuthentikEnv(key secret.HexKey, hasBootToken bool, bootToken secret.HexKey, bootPassword secret.Atom) (res secret.Secret) {
	// @ unfold acc(v.ro(), _)
	// @ unfold acc(v.a.Inv(), _)
	// @ unfold acc(v.heldMem(), 1/16)
	if !hasBootToken {
		res = secret.Join(secret.Lit("AUTHENTIK_SECRET_KEY="), key, secret.Lit("\n"))
		// @ fold acc(v.heldMem(), 1/16)
		return res
	}
	env := []secret.Part{
		secret.Lit("AUTHENTIK_SECRET_KEY="), key, secret.Lit("\n"),
		secret.Lit("AUTHENTIK_BOOTSTRAP_TOKEN="), bootToken, secret.Lit("\n"),
		secret.Lit("AUTHENTIK_BOOTSTRAP_PASSWORD="), bootPassword, secret.Lit("\n"),
		secret.Lit("AUTHENTIK_BOOTSTRAP_EMAIL='" + v.a.S.BootstrapEmail.String() + "'\n"),
	}
	// @ assert forall i int :: { &env[i] } 0 <= i && i < len(env) ==> acc(&env[i], 1/2) && (env[i] != nil && !env[i].IsLit() ==> env[i].Inner() elem secret.HolderSecrets(seq(v.held)))
	// @ secret.PartSecretsSubset(seq(env), secret.HolderSecrets(seq(v.held)))
	res = secret.Join(env...)
	// @ fold acc(v.heldMem(), 1/16)
	return res
}

// @ requires acc(v.ro(), _)
// @ preserves acc(v.heldMem(), 1/8) && v.filesMem() && v.postMem()
// @ requires envFile.Inner() elem v.heldSecrets() && api.Inner() elem v.heldSecrets()
// @ requires hasOutpost ==> outpost.Inner() elem v.heldSecrets()
// @ requires hasBootToken ==> bootToken.Inner() elem v.heldSecrets()
func (v *activation) stageAuthentikFiles(envFile secret.Secret, api secret.Atom, hasOutpost bool, outpost secret.Atom, hasBootToken bool, bootToken secret.HexKey) error {
	if hasOutpost {
		// @ unfold v.postMem()
		v.outpost = true
		// @ fold v.postMem()
	}
	// @ assert reveal inTable(staged{dir: "authentik", name: "environment", owner: accAuthentik, group: accAuthentik})
	if err := v.stage("authentik", "environment", envFile, accAuthentik, accAuthentik); err != nil {
		return err
	}
	// @ assert reveal inTable(staged{dir: "authentik", name: "api-token", owner: accRoot, group: accRoot})
	if err := v.stage("authentik", "api-token", api, accRoot, accRoot); err != nil {
		return err
	}
	if hasOutpost {
		// @ assert reveal inTable(staged{dir: "authentik", name: "outpost-token", owner: accRoot, group: accRoot})
		if err := v.stage("authentik", "outpost-token", outpost, accRoot, accRoot); err != nil {
			return err
		}
	}
	if hasBootToken {
		// @ assert reveal inTable(staged{dir: "authentik", name: "bootstrap-token", owner: accRoot, group: accRoot})
		if err := v.stage("authentik", "bootstrap-token", bootToken, accRoot, accRoot); err != nil {
			return err
		}
	}
	return nil
}

// @ preserves acc(v.ro(), _) && acc(v.heldMem(), 1/8) && v.filesMem()
// @ requires hasBootToken ==> api.Inner() elem v.heldSecrets() && bootToken.Inner() elem v.heldSecrets()
func (v *activation) checkBootstrapTokenWarning(hasBootToken bool, api secret.Atom, bootToken secret.HexKey) error {
	// @ unfold acc(v.heldMem(), 1/8)
	sameToken := hasBootToken && api.Secret().Equal(bootToken.Secret())
	// @ fold acc(v.heldMem(), 1/8)
	if sameToken {
		return v.stageTokenWarning()
	}
	return nil
}

// prepare renders every runtime file into the private stage.
//
// @ requires ctx != nil
// @ preserves acc(v.ro(), _) && v.heldMem() && v.filesMem() && v.postMem() && acc(v.session().Mem(), 1/2)
func (v *activation) prepare(ctx context.Context) error {
	if err := v.initStagingDirs(ctx); err != nil {
		return err
	}
	raw, err := v.fetchAuthentik(ctx)
	if err != nil {
		return err
	}
	ak, err := v.validateAuthentik(raw)
	if err != nil {
		return err
	}
	envFile := v.buildAuthentikEnv(ak.key, raw.hasBootToken, ak.bootToken, ak.bootPassword)
	v.keep(envFile)
	if err := v.stageAuthentikFiles(envFile, ak.api, raw.hasOutpost, ak.outpost, raw.hasBootToken, ak.bootToken); err != nil {
		return err
	}
	if err := v.prepareStateKey(ctx); err != nil {
		return err
	}
	if err := v.checkBootstrapTokenWarning(raw.hasBootToken, ak.api, ak.bootToken); err != nil {
		return err
	}
	return v.prepareOptional(ctx)
}

// @ requires ctx != nil
// @ preserves acc(v.ro(), _) && v.heldMem() && v.filesMem() && acc(v.session().Mem(), 1/2)
func (v *activation) prepareGrafana(ctx context.Context) error {
	raw, err := v.fetch(ctx, keepass.GrafanaSecretKey)
	if err != nil {
		return err
	}
	// @ unfold acc(v.heldMem(), 1/8)
	key, err := secret.NewAtom(raw, "Grafana secret key", 20, 4096)
	// @ fold acc(v.heldMem(), 1/8)
	if err != nil {
		return formatFail(err)
	}
	// @ assert reveal inTable(staged{dir: "observability", name: "grafana-secret-key", owner: accGrafana, group: accGrafana})
	return v.stage("observability", "grafana-secret-key", key, accGrafana, accGrafana)
}

// @ requires ctx != nil
// @ preserves acc(v.ro(), _) && v.heldMem() && v.filesMem() && acc(v.session().Mem(), 1/2)
func (v *activation) prepareNtfy(ctx context.Context) error {
	rawPw, err := v.fetch(ctx, keepass.NtfyAdminPassword)
	if err != nil {
		return err
	}
	rawTopic, err := v.fetch(ctx, keepass.NtfyAlertTopic)
	if err != nil {
		return err
	}
	// @ assert rawPw elem v.heldSecrets()
	// @ unfold acc(v.heldMem(), 1/8)
	pw, err := secret.NewAtom(rawPw, "ntfy administrator password", 20, 4096)
	if err != nil {
		// @ fold acc(v.heldMem(), 1/8)
		return formatFail(err)
	}
	topic, err := secret.NewNtfyTopic(rawTopic)
	if err != nil {
		// @ fold acc(v.heldMem(), 1/8)
		return formatFail(err)
	}
	hash, err := secret.Bcrypt(pw)
	// @ fold acc(v.heldMem(), 1/8)
	if err != nil {
		return formatFail(err)
	}
	v.keep(hash)
	// @ unfold acc(v.heldMem(), 1/8)
	env := secret.Join(secret.Lit("NTFY_AUTH_USERS=admin:"), hash, secret.Lit(":admin\nNTFY_AUTH_DEFAULT_ACCESS=deny-all\nNTFY_ENABLE_LOGIN=true\n"))
	// @ fold acc(v.heldMem(), 1/8)
	v.keep(env)
	// @ assert reveal inTable(staged{dir: "observability", name: "ntfy-environment", owner: accRoot, group: accRoot})
	if err := v.stage("observability", "ntfy-environment", env, accRoot, accRoot); err != nil {
		return err
	}
	// @ assert reveal inTable(staged{dir: "observability", name: "ntfy-topic", owner: accObservability, group: accObservability})
	if err := v.stage("observability", "ntfy-topic", topic, accObservability, accObservability); err != nil {
		return err
	}
	// @ assert reveal inTable(staged{dir: "observability", name: "ntfy-admin-password", owner: accObservability, group: accObservability})
	return v.stage("observability", "ntfy-admin-password", pw, accObservability, accObservability)
}

// @ requires ctx != nil
// @ preserves acc(v.ro(), _) && v.heldMem() && v.filesMem() && acc(v.session().Mem(), 1/2)
func (v *activation) prepareNutWeb(ctx context.Context) error {
	raw, err := v.fetch(ctx, keepass.NutWebguiServerKey)
	if err != nil {
		return err
	}
	// @ unfold acc(v.heldMem(), 1/8)
	key, err := secret.NewOpaque(raw, "NUT Web GUI server key")
	// @ fold acc(v.heldMem(), 1/8)
	if err != nil {
		return formatFail(err)
	}
	// @ assert reveal inTable(staged{dir: "power", name: "nut-webgui-server-key", owner: accRoot, group: accRoot})
	return v.stage("power", "nut-webgui-server-key", key, accRoot, accRoot)
}

// @ requires ctx != nil
// @ preserves acc(v.ro(), _) && v.heldMem() && v.filesMem() && acc(v.session().Mem(), 1/2)
func (v *activation) prepareZFS(ctx context.Context) error {
	raw, err := v.fetch(ctx, keepass.ZFSDatasetKey)
	if err != nil {
		return err
	}
	// @ unfold acc(v.heldMem(), 1/8)
	key, err := secret.NewOpaque(raw, "ZFS dataset key")
	// @ fold acc(v.heldMem(), 1/8)
	if err != nil {
		return formatFail(err)
	}
	// @ assert reveal inTable(staged{dir: "zfs", name: "dataset-key", owner: accRoot, group: accRoot})
	return v.stage("zfs", "dataset-key", key, accRoot, accRoot)
}

// @ requires ctx != nil
// @ preserves acc(v.ro(), _) && v.heldMem() && v.filesMem() && acc(v.session().Mem(), 1/2)
func (v *activation) prepareSignIn(ctx context.Context) error {
	raw, err := v.fetch(ctx, keepass.ApplicationSignInKey)
	if err != nil {
		return err
	}
	// @ unfold acc(v.heldMem(), 1/8)
	key, err := secret.NewAtom(raw, "Key of the application sign-ins", 32, 4096)
	// @ fold acc(v.heldMem(), 1/8)
	if err != nil {
		return formatFail(err)
	}
	// @ assert reveal inTable(staged{dir: "sign-in", name: "key", owner: accRoot, group: accRoot})
	return v.stage("sign-in", "key", key, accRoot, accRoot)
}

// @ requires ctx != nil
// @ preserves acc(v.ro(), _) && v.heldMem() && v.filesMem() && acc(v.session().Mem(), 1/2)
func (v *activation) prepareVaultwarden(ctx context.Context) error {
	rawAdmin, err := v.fetch(ctx, keepass.VaultwardenAdmin)
	if err != nil {
		return err
	}
	// @ unfold acc(v.heldMem(), 1/8)
	admin, err := secret.NewAtom(rawAdmin, "Vaultwarden administrator token", 8, 4096)
	if err != nil {
		// @ fold acc(v.heldMem(), 1/8)
		return formatFail(err)
	}
	hash, err := secret.Argon2idPHC(admin)
	// @ fold acc(v.heldMem(), 1/8)
	if err != nil {
		return formatFail(err)
	}
	v.keep(hash)
	// @ unfold acc(v.heldMem(), 1/8)
	env := secret.Join(secret.Lit("ADMIN_TOKEN='"), hash, secret.Lit("'\n"))
	// @ fold acc(v.heldMem(), 1/8)
	v.keep(env)
	// @ assert reveal inTable(staged{dir: "vaultwarden", name: "environment", owner: accRoot, group: accRoot})
	return v.stage("vaultwarden", "environment", env, accRoot, accRoot)
}

// The secrets that another service issued to the operator.
const (
	cloudSyncLabel = "cloud sync configuration"
	tailscaleLabel = "Tailscale auth key"
	netbirdLabel   = "NetBird setup key"
)

// prepareLine stages a secret that the operator stored with command. What needs
// it refuses to run without a usable one, but the NAS still unlocks.
//
// @ requires ctx != nil && e.Valid()
// @ requires inTable(staged{dir: dir, name: name, owner: accRoot, group: accRoot})
// @ requires name != "environment" && name != "ntfy-environment"
// @ preserves acc(v.ro(), _) && v.heldMem() && v.filesMem() && acc(v.session().Mem(), 1/2)
func (v *activation) prepareLine(ctx context.Context, e keepass.Entry, label, command, dir, name string) error {
	raw, ok, err := v.optional(ctx, e)
	if err != nil {
		return err
	}
	// @ unfold acc(v.ro(), _)
	if !ok {
		v.a.warn("WARNING: No " + label + " is stored. Run nas-secrets " + command + ".")
		return nil
	}
	// @ unfold acc(v.heldMem(), 1/8)
	line, err := secret.NewAtom(raw, label, 1, secret.MaxLineRunes)
	// @ fold acc(v.heldMem(), 1/8)
	if err != nil {
		v.a.warn("WARNING: The " + label + " in KeePassXC has characters that it cannot have. Run nas-secrets " + command + ".")
		return nil
	}
	return v.stage(dir, name, line, accRoot, accRoot)
}

// @ requires ctx != nil
// @ preserves acc(v.ro(), _) && v.heldMem() && v.filesMem() && acc(v.session().Mem(), 1/2)
func (v *activation) prepareBackup(ctx context.Context) error {
	raw, err := v.fetch(ctx, keepass.BackupSecretsKey)
	if err != nil {
		return err
	}
	// @ unfold acc(v.heldMem(), 1/8)
	key, err := secret.NewHexKey(raw, 64, "Backup secrets key")
	// @ fold acc(v.heldMem(), 1/8)
	if err != nil {
		return formatFail(err)
	}
	// @ assert reveal inTable(staged{dir: "backup", name: "secrets-key", owner: accRoot, group: accRoot})
	return v.stage("backup", "secrets-key", key, accRoot, accRoot)
}

// @ requires ctx != nil
// @ preserves acc(v.ro(), _) && v.heldMem() && v.filesMem() && acc(v.session().Mem(), 1/2)
func (v *activation) prepareOptional(ctx context.Context) error {
	// @ unfold acc(v.ro(), _)
	if err := v.a.createApplicationSecrets(ctx, v.sess); err != nil {
		return err
	}
	// @ unfold acc(v.a.Inv(), _)
	f := v.a.S.Features
	if f.Observability && f.Grafana {
		if err := v.prepareGrafana(ctx); err != nil {
			return err
		}
	}
	if f.Ntfy {
		if err := v.prepareNtfy(ctx); err != nil {
			return err
		}
	}
	if f.NutWeb {
		if err := v.prepareNutWeb(ctx); err != nil {
			return err
		}
	}
	if f.ZFSEncryption {
		if err := v.prepareZFS(ctx); err != nil {
			return err
		}
	}
	if f.Backup {
		if err := v.prepareBackup(ctx); err != nil {
			return err
		}
	}
	if err := v.prepareSignIn(ctx); err != nil {
		return err
	}
	if f.Vaultwarden {
		if err := v.prepareVaultwarden(ctx); err != nil {
			return err
		}
	}
	if f.CloudSync {
		// @ assert reveal inTable(staged{dir: "cloud-sync", name: "rclone-config", owner: accRoot, group: accRoot})
		if err := v.prepareLine(ctx, keepass.CloudSyncConfig, cloudSyncLabel, "set-cloud-sync-config", "cloud-sync", "rclone-config"); err != nil {
			return err
		}
	}
	if f.Tailscale {
		// @ assert reveal inTable(staged{dir: "remote-access", name: "tailscale-auth-key", owner: accRoot, group: accRoot})
		if err := v.prepareLine(ctx, keepass.TailscaleAuthKey, tailscaleLabel, "set-tailscale-auth-key", "remote-access", "tailscale-auth-key"); err != nil {
			return err
		}
	}
	if f.Netbird {
		// @ assert reveal inTable(staged{dir: "remote-access", name: "netbird-setup-key", owner: accRoot, group: accRoot})
		if err := v.prepareLine(ctx, keepass.NetbirdSetupKey, netbirdLabel, "set-netbird-setup-key", "remote-access", "netbird-setup-key"); err != nil {
			return err
		}
	}
	return nil
}
