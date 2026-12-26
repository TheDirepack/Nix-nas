// +gobra

package nassecrets

import (
	"context"
	"errors"
	"os"

	"github.com/TheDirepack/Nix-nas/go/internal/cmdexec"
	"github.com/TheDirepack/Nix-nas/go/internal/hostfs"
	"github.com/TheDirepack/Nix-nas/go/internal/secret"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

// @ requires ctx != nil && acc(a.Inv(), _) && target.IsClean()
func (a *App) mkdirStage(ctx context.Context, target syspath.Abs, mode cmdexec.Mode, group syspath.Account) error {
	// @ unfold acc(a.Inv(), _)
	if !a.Escalates {
		gid, err := hostfs.GroupID(group)
		if err != nil {
			return err
		}
		return hostfs.Mkdir(target, 0, gid, uint32(mode))
	}
	return a.root(ctx, cmdexec.Root(cmdexec.Install, cmdexec.Word("-d"), cmdexec.Word("-m"), mode,
		cmdexec.Word("-o"), accRoot, cmdexec.Word("-g"), group, target))
}

// @ requires ctx != nil && acc(a.Inv(), _) && rootStage.IsClean()
func (a *App) prepareStageDirs(ctx context.Context, rootStage syspath.Abs) error {
	// @ unfold acc(a.Inv(), _)
	f := a.S.Features
	if a.Escalates {
		if res, err := a.R.Run(ctx, cmdexec.New(cmdexec.Sudo, cmdexec.Word("-v")).Stderr(cmdexec.Inherit)); err != nil || !res.OK() {
			return fail(ExitFailure, "sudo authorization is unavailable.")
		}
	}
	if err := a.mkdirStage(ctx, rootStage, 0o711, accRoot); err != nil {
		return err
	}
	if err := a.mkdirStage(ctx, rootStage.Join(syspath.MustName("authentik")), 0o750, accAuthentik); err != nil {
		return err
	}
	if err := a.mkdirStage(ctx, rootStage.Join(syspath.MustName("state")), 0o700, accRoot); err != nil {
		return err
	}
	if err := a.mkdirStage(ctx, rootStage.Join(syspath.MustName("sign-in")), 0o700, accRoot); err != nil {
		return err
	}
	if f.Vaultwarden {
		if err := a.mkdirStage(ctx, rootStage.Join(syspath.MustName("vaultwarden")), 0o700, accRoot); err != nil {
			return err
		}
	}
	if f.CloudSync {
		if err := a.mkdirStage(ctx, rootStage.Join(syspath.MustName("cloud-sync")), 0o700, accRoot); err != nil {
			return err
		}
	}
	if f.Tailscale || f.Netbird {
		if err := a.mkdirStage(ctx, rootStage.Join(syspath.MustName("remote-access")), 0o700, accRoot); err != nil {
			return err
		}
	}
	if f.ZFSEncryption {
		if err := a.mkdirStage(ctx, rootStage.Join(syspath.MustName("zfs")), 0o700, accRoot); err != nil {
			return err
		}
	}
	if f.Backup {
		if err := a.mkdirStage(ctx, rootStage.Join(syspath.MustName("backup")), 0o700, accRoot); err != nil {
			return err
		}
	}
	if f.Observability || f.Ntfy {
		if err := a.mkdirStage(ctx, rootStage.Join(syspath.MustName("observability")), 0o750, accObservability); err != nil {
			return err
		}
	}
	if f.NutWeb {
		if err := a.mkdirStage(ctx, rootStage.Join(syspath.MustName("power")), 0o700, accRoot); err != nil {
			return err
		}
	}
	return nil
}

// @ requires ctx != nil && acc(v.ro(), _) && rootStage.IsClean() && file != nil && acc(file, _) && inTable(*file)
func (v *activation) installFile(ctx context.Context, root *os.Root, rootStage syspath.Abs, file *staged) error {
	// @ unfold acc(v.ro(), _)
	a := v.a
	// @ assert inTable(*file)
	relative := file.name
	if file.dir != "" {
		relative = file.dir + "/" + file.name
	}
	if root != nil {
		uid, uidErr := hostfs.UserID(file.owner)
		gid, gidErr := hostfs.GroupID(file.group)
		if err := errors.Join(uidErr, gidErr); err != nil {
			return err
		}
		return secret.InstallPrivateFile(v.local, relative, root, relative, uid, gid, false)
	}
	st, err := v.local.Lstat(relative)
	isReg := false
	if err == nil {
		isReg = st.Mode().IsRegular()
	}
	if !isReg {
		return fail(ExitFailure, "Refusing to install a non-regular or symlink secret source: %s/%s", v.localAt, relative)
	}
	src, srcErr := syspath.NewAbs(v.localAt.String() + "/" + relative)
	dst, dstErr := syspath.NewAbs(rootStage.String() + "/" + relative)
	if err := errors.Join(srcErr, dstErr); err != nil {
		return err
	}
	return a.root(ctx, cmdexec.Root(cmdexec.Install, cmdexec.Word("-m"), cmdexec.Mode(0o400),
		cmdexec.Word("-o"), file.owner, cmdexec.Word("-g"), file.group, cmdexec.Word("--"), src, dst))
}

// installReady creates the empty marker that ends an installation. It is not part
// of install, whose loop facts make the prover unreliable for this call.
//
// @ requires ctx != nil && acc(a.Inv(), _) && rootStage.IsClean()
func (a *App) installReady(ctx context.Context, rootStage syspath.Abs) error {
	return a.root(ctx, cmdexec.Root(cmdexec.Install, cmdexec.Word("-m"), cmdexec.Mode(0o400), cmdexec.Word("-o"), accRoot,
		cmdexec.Word("-g"), accRoot, syspath.MustAbs("/dev/null"), rootStage.Join(syspath.MustName("ready"))))
}

// @ requires ctx != nil && acc(v.ro(), _) && acc(v.filesMem(), _) && rootStage.IsClean()
func (v *activation) install(ctx context.Context, rootStage syspath.Abs) error {
	// @ unfold acc(v.ro(), _)
	a := v.a
	// @ unfold acc(a.Inv(), _)
	if err := a.prepareStageDirs(ctx, rootStage); err != nil {
		return err
	}
	var root *os.Root
	if !a.Escalates {
		var err error
		root, err = hostfs.OpenRoot(rootStage)
		if err != nil {
			return err
		}
		defer closeRoot(root)
	}
	// @ unfold acc(v.filesMem(), _)
	files := v.files
	// @ ghost fs := seq(files)
	// @ invariant acc(v.ro(), _) && acc(a.Inv(), _)
	// @ invariant forall i int :: { &files[i] } 0 <= i && i < len(files) ==> acc(&files[i], _) && files[i] != nil
	// @ invariant seq(files) == fs
	// @ invariant forall s *staged :: { s elem fs } s elem fs ==> acc(s, _) && inTable(*s)
	for _, file := range files /*@ with i0 @*/ {
		// @ assert file == fs[i0] && file elem fs
		if err := v.installFile(ctx, root, rootStage, file); err != nil {
			return err
		}
	}
	if root != nil {
		return secret.InstallPrivateFile(nil, "", root, "ready", 0, 0, false)
	}
	return a.installReady(ctx, rootStage)
}
