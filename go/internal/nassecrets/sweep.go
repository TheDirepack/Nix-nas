// +gobra

package nassecrets

import (
	"context"
	"os"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/cmdexec"
	"github.com/TheDirepack/Nix-nas/go/internal/hostfs"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

// previousTree is where a transaction directory holds the former live tree. One
// that still has it was kept for recovery; without it the live tree was never
// moved, or its replacement was committed.
const previousTree = "previous"

// listDir names the entries of a directory below the runtime root, which only
// root can change.
//
// @ requires ctx != nil && acc(a.Inv(), _) && p.IsClean()
// @ ensures err == nil ==> forall i int :: { &names[i] } 0 <= i && i < len(names) ==> acc(&names[i])
func (a *App) listDir(ctx context.Context, p syspath.Abs) (names []string, err error) {
	// @ unfold acc(a.Inv(), _)
	if !a.Escalates {
		if err := hostfs.CheckDir(p); err != nil {
			return nil, err
		}
		entries, err := os.ReadDir(p.String())
		if err != nil {
			return nil, err
		}
		return entryNames(entries), nil
	}
	res, err := a.R.RunRoot(ctx, cmdexec.Root(cmdexec.Ls, cmdexec.Word("-A"), cmdexec.Word("-1"), cmdexec.Word("--"), p).Stdout(cmdexec.Capture).Stderr(cmdexec.Inherit))
	if err != nil {
		return nil, err
	}
	if !res.OK() {
		return nil, fail(ExitFailure, "Unable to list %s.", p)
	}
	if output := strings.TrimSuffix(string(res.Stdout), "\n"); output != "" {
		names = strings.Split(output, "\n")
	}
	return names, nil
}

// @ preserves forall i int :: { &entries[i] } 0 <= i && i < len(entries) ==> acc(&entries[i], 1/2) && entries[i] != nil
// @ ensures len(names) == len(entries)
// @ ensures forall i int :: { &names[i] } 0 <= i && i < len(names) ==> acc(&names[i]) && names[i] == entries[i].Name()
// @ decreases
func entryNames(entries []os.DirEntry) (names []string) {
	names = make([]string, len(entries))
	// @ invariant 0 <= i && i <= len(entries) && len(names) == len(entries)
	// @ invariant forall j int :: { &entries[j] } 0 <= j && j < len(entries) ==> acc(&entries[j], 1/2) && entries[j] != nil
	// @ invariant forall j int :: { &names[j] } 0 <= j && j < len(names) ==> acc(&names[j])
	// @ invariant forall j int :: { &names[j] } 0 <= j && j < i ==> names[j] == entries[j].Name()
	// @ decreases len(entries) - i
	for i := 0; i < len(entries); i++ {
		names[i] = entries[i].Name()
	}
	return names
}

// keptForRecovery recognises the transaction directories that a rollback left
// behind on purpose.
//
// @ preserves forall i int :: { &names[i] } 0 <= i && i < len(names) ==> acc(&names[i], 1/2)
// @ ensures res == (exists i int :: { names[i] } 0 <= i && i < len(names) && names[i] == previousTree)
// @ decreases
func keptForRecovery(names []string) (res bool) {
	// @ invariant 0 <= i && i <= len(names)
	// @ invariant forall j int :: { &names[j] } 0 <= j && j < len(names) ==> acc(&names[j], 1/2)
	// @ invariant forall j int :: { names[j] } 0 <= j && j < i ==> names[j] != previousTree
	// @ decreases len(names) - i
	for i := 0; i < len(names); i++ {
		if names[i] == previousTree {
			return true
		}
	}
	return false
}

// sweepRuntime removes the secrets that a killed or failed activation left
// behind. The caller holds the lock, so no activation still uses them. Trees
// kept for recovery, and any that cannot be read, stay and are named.
//
// @ requires ctx != nil && acc(a.Inv(), _)
func (a *App) sweepRuntime(ctx context.Context) (kept bool, err error) {
	fs := a.txnFS()
	// @ unfold acc(a.Inv(), _)
	if err := fs.RemoveAll(ctx, a.S.RuntimeRoot.Join(syspath.MustName("staging"))); err != nil {
		return false, err
	}
	root := a.S.RuntimeRoot.Join(syspath.MustName("transactions"))
	if !fs.Exists(ctx, root) {
		return false, nil
	}
	names, err := a.listDir(ctx, root)
	if err != nil {
		return false, err
	}
	// @ invariant 0 <= i && i <= len(names)
	// @ invariant forall j int :: { &names[j] } 0 <= j && j < len(names) ==> acc(&names[j])
	// @ invariant acc(a.Inv(), _) && acc(fs.Mem(), _) && root.IsClean()
	for i := 0; i < len(names); i++ {
		name, err := syspath.NewName(names[i])
		if err != nil {
			return kept, formatFail(err)
		}
		dir := root.Join(name)
		trees, err := a.listDir(ctx, dir)
		if err != nil || keptForRecovery(trees) {
			kept = true
			a.warn("WARNING: a failed activation kept the previous secrets for recovery in " + dir.String() +
				". When they are no longer needed, remove them with: sudo rm -rf -- " + dir.String())
			continue
		}
		// @ assert !(exists j int :: { trees[j] } 0 <= j && j < len(trees) && trees[j] == previousTree)
		if err := fs.RemoveAll(ctx, dir); err != nil {
			return kept, err
		}
	}
	return kept, nil
}
