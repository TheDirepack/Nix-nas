// +gobra

package nassecrets

import (
	"context"
	"io"
	"os"
	"strconv"

	"golang.org/x/sys/unix"

	"github.com/TheDirepack/Nix-nas/go/internal/cmdexec"
	"github.com/TheDirepack/Nix-nas/go/internal/hostfs"
	"github.com/TheDirepack/Nix-nas/go/internal/keepass"
	"github.com/TheDirepack/Nix-nas/go/internal/outcome"
	"github.com/TheDirepack/Nix-nas/go/internal/secret"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
	"github.com/TheDirepack/Nix-nas/go/internal/txn"
)

// postSetup is evidence that first-start setup completed. Only
// detectPostSetup constructs it and only RuntimeMode calls that, so setup
// activation cannot rotate the boot key, link the unlocked environment or
// retire boot-side credentials.
type postSetup struct {
	retireBootEnvironment bool
}

// @ requires ctx != nil && acc(a.Inv(), _)
// @ ensures res != nil ==> acc(res) && !res.retireBootEnvironment
func (a *App) detectPostSetup(ctx context.Context, _ RuntimeMode) (res *postSetup) {
	// @ unfold acc(a.Inv(), _)
	if !a.rootTest(ctx, "-e", a.S.SetupState) {
		return nil
	}
	return &postSetup{}
}

// rotateBootKey replaces the Authentik key that setup adopted from a
// plaintext first-boot file, before that file is retired. A symlinked
// runtime environment means this boot still uses the file.
//
// @ requires ctx != nil
// @ preserves acc(v.ro(), _) && v.heldMem() && v.postMem() && acc(v.session().Mem(), 1/2)
// @ requires unfolding v.postMem() in v.post == post && post != nil
// @ ensures unfolding v.postMem() in v.post == post
func (v *activation) rotateBootKey(ctx context.Context, post *postSetup) error {
	// @ unfold acc(v.ro(), _)
	// @ assert unfolding v.postMem() in runtimeMode(v.mode)
	a := v.a
	// @ unfold acc(a.Inv(), _)
	bootEnv := a.S.AuthentikCredentialDir.Join(syspath.MustName("environment"))
	if !a.rootTest(ctx, "-e", bootEnv) || a.rootTest(ctx, "-L", a.S.AuthentikRuntimeEnvironmentFile) {
		return nil
	}
	var st /*@@@*/ unix.Stat_t
	if err := unix.Lstat(a.S.Database.String(), &st); err != nil {
		return fail(ExitFailure, "Unable to inspect the KeePassXC database: %v", err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return fail(ExitFailure, "The KeePassXC database is not a regular file: %s", a.S.Database)
	}
	uid, gid, mode := int(st.Uid), int(st.Gid), st.Mode&0o777

	if err := v.sess.EnsureGroup(ctx); err != nil {
		return formatFail(err)
	}
	key, err := secret.RandomHex(64)
	if err != nil {
		return formatFail(err)
	}
	v.keep(key)
	// @ unfold acc(v.heldMem(), 1/8)
	storeErr := v.sess.Store(ctx, keepass.AuthentikSecretKey, key)
	// @ fold acc(v.heldMem(), 1/8)
	if storeErr != nil {
		return formatFail(storeErr)
	}
	// KeePassXC saves by replacing the file; a root activation must not take
	// the database away from its administrator owner.
	if !a.Escalates {
		if err := hostfs.RestoreFileMetadata(a.S.Database, uid, gid, mode); err != nil {
			return err
		}
	} else {
		owner := cmdexec.Word(strconv.Itoa(uid) + ":" + strconv.Itoa(gid))
		if err := a.root(ctx, cmdexec.Root(cmdexec.Chown, cmdexec.Word("--"), owner, a.S.Database)); err != nil {
			return err
		}
		if err := a.root(ctx, cmdexec.Root(cmdexec.Chmod, cmdexec.Word("--"), cmdexec.Mode(mode), a.S.Database)); err != nil {
			return err
		}
	}
	// @ unfold v.postMem()
	post.retireBootEnvironment = true
	// @ fold v.postMem()
	a.say("Rotated the Authentik secret key held in KeePassXC; the first-boot copy will be removed.")
	return nil
}

// linkUnlockedEnvironment requires *txn.Swapped: Authentik is not linked to the
// previous tree.
//
// @ requires ctx != nil && acc(a.Inv(), _) && swapped != nil && runtimeMode(mode)
// @ preserves acc(swapped.Token(), 1/2)
func (post *postSetup) linkUnlockedEnvironment(ctx context.Context, a *App, swapped *txn.Swapped /*@, ghost mode Mode @*/) error {
	// @ unfold acc(a.Inv(), _)
	return a.replaceLink(ctx,
		a.S.SecretRoot.Join(syspath.MustName("authentik")).Join(syspath.MustName("environment")),
		a.S.AuthentikUnlockedEnvironmentFile)
}

// afterCommit needs Committed evidence. Locked boots need only the
// least-privilege outpost token on disk; the superuser API token now
// resolves through the KeePass tree.
//
// @ requires ctx != nil && acc(v.ro(), _) && acc(v.postMem(), _) && acc(done.Mem(), _)
func (v *activation) afterCommit(ctx context.Context, done txn.Committed) error {
	// @ unfold acc(v.ro(), _)
	// @ unfold acc(v.postMem(), _)
	a := v.a
	if v.post == nil {
		return nil
	}
	// @ assert runtimeMode(v.mode)
	// @ unfold acc(a.Inv(), _)
	boot := a.S.AuthentikCredentialDir
	bootOutpost := boot.Join(syspath.MustName("outpost-token"))
	liveOutpost := done.Root().Join(syspath.MustName("authentik")).Join(syspath.MustName("outpost-token"))
	refreshed := false
	if v.outpost {
		err := a.installOutpost(ctx, liveOutpost, bootOutpost)
		refreshed = err == nil || outcome.IsCommitted(err)
		if refreshed && err != nil {
			a.warn("WARNING: the boot-side Authentik outpost token is replaced, but a power loss now can still undo that: %v", err)
		}
	}
	if refreshed {
		// @ assert v.outpost
		if err := a.removeFile(ctx, boot.Join(syspath.MustName("api-token"))); err != nil {
			return err
		}
		if err := a.replaceLink(ctx, bootOutpost, a.S.AuthentikRuntimeOutpostTokenFile); err != nil {
			return err
		}
		if err := a.replaceLink(ctx, a.S.AuthentikAPITokenFile, a.S.AuthentikRuntimeAPITokenFile); err != nil {
			return err
		}
	} else {
		a.warn("WARNING: the boot-side Authentik outpost token was not refreshed; browser unlock may be unavailable after reboot.")
	}
	if v.post.retireBootEnvironment {
		// @ assert v.post.retireBootEnvironment
		return a.removeFile(ctx, boot.Join(syspath.MustName("environment")))
	}
	return nil
}

// maxRecordBytes is far above the record of a pool with many disks.
const maxRecordBytes = 1024 * 1024

// @ ensures err == nil ==> forall i int :: { &res[i] } 0 <= i && i < len(res) ==> acc(&res[i])
func readRecord(name string) (res []byte, err error) {
	file, err := os.Open(name) // #nosec G304 -- the configuration names the record of the pool
	if err != nil {
		return nil, err
	}
	raw, err := io.ReadAll(io.LimitReader(file, maxRecordBytes+1))
	_ = file.Close()
	if err != nil {
		return nil, err
	}
	if len(raw) > maxRecordBytes {
		return nil, fail(ExitFailure, "The record of the pool is too long.")
	}
	return raw, nil
}

// storeLayout copies the record of the pool to the database, for a recovery
// without the system disk. The unlock succeeds without it.
//
// @ requires ctx != nil && acc(a.Inv(), _) && s != nil
// @ preserves acc(s.Mem(), 1/2)
func (a *App) storeLayout(ctx context.Context, s *keepass.Session) error {
	// @ unfold acc(a.Inv(), _)
	raw, err := readRecord(a.S.StorageRecord.String())
	if err != nil {
		return err
	}
	layout := secret.TrimTrailingNewlines(secret.FromBytes(raw))
	defer layout.Destroy()
	if layout.HasControl() {
		return fail(ExitFailure, "The record of the pool must be one line.")
	}
	stored, _, err := s.GetOptional(ctx, keepass.StorageLayout)
	defer stored.Destroy()
	if err != nil || stored.Equal(layout) {
		return err
	}
	return s.Store(ctx, keepass.StorageLayout, layout)
}

// @ requires ctx != nil && acc(a.Inv(), _) && from.IsClean() && to.IsClean()
func (a *App) installOutpost(ctx context.Context, from, to syspath.Abs) error {
	// @ unfold acc(a.Inv(), _)
	if a.Escalates {
		return a.root(ctx, cmdexec.Root(cmdexec.Install, cmdexec.Word("-m"), cmdexec.Mode(0o400),
			cmdexec.Word("-o"), accRoot, cmdexec.Word("-g"), accRoot, from, to))
	}
	src, err := hostfs.OpenRoot(from.Dir())
	if err != nil {
		return err
	}
	defer closeRoot(src)
	dst, err := hostfs.OpenRoot(to.Dir())
	if err != nil {
		return err
	}
	defer closeRoot(dst)
	return secret.InstallPrivateFile(src, from.Base(), dst, to.Base(), 0, 0, true)
}
