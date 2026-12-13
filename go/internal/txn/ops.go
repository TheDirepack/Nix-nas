package txn

import (
	"context"
	"fmt"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/TheDirepack/Nix-nas/go/internal/cmdexec"
	"github.com/TheDirepack/Nix-nas/go/internal/hostfs"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

type DirectFS struct{}

// @ pred (DirectFS) Mem() { true }

// @ DirectFS implements FS

// IsDir reports a directory, not a link to one.
//
// @ requires p.IsClean()
func (DirectFS) IsDir(_ context.Context, p syspath.Abs) bool { return fileType(p, unix.S_IFDIR) }

// IsFile reports a regular file, not a link to one.
//
// @ requires p.IsClean()
func (DirectFS) IsFile(_ context.Context, p syspath.Abs) bool { return fileType(p, unix.S_IFREG) }

// IsSymlink reports a symlink.
//
// @ requires p.IsClean()
func (DirectFS) IsSymlink(_ context.Context, p syspath.Abs) bool { return fileType(p, unix.S_IFLNK) }

// Exists reports any entry, including a dangling symlink.
//
// @ requires p.IsClean()
func (DirectFS) Exists(_ context.Context, p syspath.Abs) bool {
	_, err := hostfs.Lstat(p)
	return err == nil
}

// @ requires p.IsClean()
func fileType(p syspath.Abs, want uint32) bool {
	st, err := hostfs.Lstat(p)
	return err == nil && uint32(st.Mode)&unix.S_IFMT == want
}

// Realpath returns p once no component of it is a symlink.
//
// @ requires p.IsClean()
func (DirectFS) Realpath(_ context.Context, p syspath.Abs) (string, error) {
	if err := hostfs.CheckDir(p); err != nil {
		return "", err
	}
	return p.String(), nil
}

// Move fails if the destination already exists.
//
// @ requires ctx != nil && src.IsClean() && dst.IsClean()
func (DirectFS) Move(ctx context.Context, src, dst syspath.Abs) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return hostfs.MoveNoReplace(src, dst)
}

// RemoveAll removes the tree without following symlinks.
//
// @ requires p.IsClean()
func (DirectFS) RemoveAll(_ context.Context, p syspath.Abs) error { return hostfs.RemoveAll(p) }

// PrivilegedFS observes the filesystem the privileged swap operates on.
// Transaction trees live under root-owned 0700 directories that the calling
// administrator cannot traverse, so every observation runs as root.
type PrivilegedFS struct{ Runner cmdexec.Runner }

// @ pred (f PrivilegedFS) Mem() { f.Runner != nil && acc(f.Runner.Mem(), _) }

// @ PrivilegedFS implements FS

// @ requires acc(f.Mem(), _) && ctx != nil
func (f PrivilegedFS) test(ctx context.Context, flag string, p syspath.Abs) bool {
	// @ unfold acc(f.Mem(), _)
	res, err := f.Runner.RunRoot(ctx, cmdexec.Root(cmdexec.Test, cmdexec.Word(flag), p))
	return err == nil && res.OK()
}

// IsDir inspects directory membership using the same privileges as the swap.
//
// @ requires acc(f.Mem(), _) && ctx != nil
func (f PrivilegedFS) IsDir(ctx context.Context, p syspath.Abs) bool { return f.test(ctx, "-d", p) }

// IsFile inspects file type using the same privileges as the swap.
//
// @ requires acc(f.Mem(), _) && ctx != nil
func (f PrivilegedFS) IsFile(ctx context.Context, p syspath.Abs) bool { return f.test(ctx, "-f", p) }

// IsSymlink detects the link without dereferencing its destination.
//
// @ requires acc(f.Mem(), _) && ctx != nil
func (f PrivilegedFS) IsSymlink(ctx context.Context, p syspath.Abs) bool { return f.test(ctx, "-L", p) }

// Exists checks whether the selected path resolves under the swap privileges.
//
// @ requires acc(f.Mem(), _) && ctx != nil
func (f PrivilegedFS) Exists(ctx context.Context, p syspath.Abs) bool { return f.test(ctx, "-e", p) }

// Realpath resolves the path using the same privileges as the swap.
//
// @ requires acc(f.Mem(), _) && ctx != nil
func (f PrivilegedFS) Realpath(ctx context.Context, p syspath.Abs) (string, error) {
	// @ unfold acc(f.Mem(), _)
	res, err := f.Runner.RunRoot(ctx, cmdexec.Root(cmdexec.Realpath, cmdexec.Word("-e"), cmdexec.Word("--"), p).Stdout(cmdexec.Capture))
	if err != nil {
		return "", err
	}
	if !res.OK() {
		return "", fmt.Errorf("realpath exited %d", res.Code)
	}
	return strings.TrimSuffix(string(res.Stdout), "\n"), nil
}

// StepError carries a failed command's exit status.
type StepError struct {
	Argv []string
	Code int
}

/*@
pred (e *StepError) ErrorMem() { acc(e, _) && forall i int :: { &e.Argv[i] } 0 <= i && i < len(e.Argv) ==> acc(&e.Argv[i], _) }

ghost
requires acc(e.ErrorMem(), _)
decreases
pure func (e *StepError) IsDuplicableMem() bool { return true }

ghost
preserves e.ErrorMem()
ensures e.IsDuplicableMem() == old(e.IsDuplicableMem())
ensures e.IsDuplicableMem() ==> e.ErrorMem()
decreases
func (e *StepError) Duplicate() {
	unfold e.ErrorMem()
	fold e.ErrorMem()
	fold e.ErrorMem()
}
@*/

// Error identifies the failed transaction command and its exit status.
//
// @ preserves e.ErrorMem()
// @ ensures e.IsDuplicableMem() == old(e.IsDuplicableMem())
// @ decreases
func (e *StepError) Error() string {
	// @ unfold e.ErrorMem()
	// @ defer fold e.ErrorMem()
	return fmt.Sprintf("%s exited with status %d", strings.Join(e.Argv, " "), e.Code)
}

// @ requires runner != nil && acc(runner.Mem(), _) && ctx != nil && acc(c.Inv(), _)
func runRoot(ctx context.Context, runner cmdexec.Runner, c cmdexec.Privileged) error {
	res, err := runner.RunRoot(ctx, c.Stderr(cmdexec.Inherit))
	if err != nil {
		return err
	}
	if !res.OK() {
		return &StepError{Argv: c.Argv(), Code: res.Code}
	}
	return nil
}

// Move uses a no-replace rename under the transaction's privileged runner.
//
// @ requires acc(f.Mem(), _) && ctx != nil
func (f PrivilegedFS) Move(ctx context.Context, src, dst syspath.Abs) error {
	// @ unfold acc(f.Mem(), _)
	return runRoot(ctx, f.Runner, cmdexec.Root(cmdexec.Mv, cmdexec.Word("-T"), cmdexec.Word("--no-copy"), cmdexec.Word("--update=none-fail"), cmdexec.Word("--"), src, dst))
}

// RemoveAll removes the transaction path with the privileged runner.
//
// @ requires acc(f.Mem(), _) && ctx != nil
func (f PrivilegedFS) RemoveAll(ctx context.Context, p syspath.Abs) error {
	// @ unfold acc(f.Mem(), _)
	return runRoot(ctx, f.Runner, cmdexec.Root(cmdexec.Rm, cmdexec.Word("-rf"), cmdexec.Word("--"), p))
}

// PrivilegedSystemd runs systemctl as root.
type PrivilegedSystemd struct{ Runner cmdexec.Runner }

// @ pred (s PrivilegedSystemd) Mem() { s.Runner != nil && acc(s.Runner.Mem(), _) }

// @ PrivilegedSystemd implements Systemd

// parseConsistsOf validates and decodes the ConsistsOf list printed by
// systemctl. Entries containing a backslash are shell-quoted by systemctl, so
// quoted entries are unwrapped and doubled backslashes collapsed before
// validation. Unit names cannot contain whitespace or quotes.
//
// @ ensures err == nil ==> forall i int :: { &res[i] } 0 <= i && i < len(res) ==> acc(&res[i])
// @ ensures err != nil ==> res == nil
func parseConsistsOf(output string) (res []syspath.Member, err error) {
	tokens := strings.Fields(output)
	res = []syspath.Member{}
	// @ invariant 0 <= i && i <= len(tokens)
	// @ invariant forall j int :: { &tokens[j] } 0 <= j && j < len(tokens) ==> acc(&tokens[j], _)
	// @ invariant forall j int :: { &res[j] } 0 <= j && j < len(res) ==> acc(&res[j])
	for i := 0; i < len(tokens); i++ {
		token := tokens[i]
		if len(token) >= 2 && token[0] == '"' && token[len(token)-1] == '"' {
			token = strings.ReplaceAll(token[1:len(token)-1], `\\`, `\`)
		}
		member, err := syspath.NewMember(token)
		if err != nil {
			return nil, err
		}
		res = append( /*@ perm(1/2), @*/ res, member)
	}
	return res, nil
}

// Show observes the unit state and whether a job is queued.
//
// @ requires acc(s.Mem(), _) && ctx != nil
func (s PrivilegedSystemd) Show(ctx context.Context, t syspath.Target) (string, error) {
	// @ unfold acc(s.Mem(), _)
	// --all makes systemctl print an explicit empty Job= when none is queued.
	c := cmdexec.Root(cmdexec.Systemctl, cmdexec.Word("show"), cmdexec.Word("--all"),
		cmdexec.Word("--property=LoadState"), cmdexec.Word("--property=ActiveState"), cmdexec.Word("--property=Job"), t).
		Stdout(cmdexec.Capture)
	res, err := s.Runner.RunRoot(ctx, c)
	if err != nil {
		return "", err
	}
	if !res.OK() {
		return "", &StepError{Argv: c.Argv(), Code: res.Code}
	}
	return string(res.Stdout), nil
}

// Stop waits for the transaction target to stop. The stop job is
// irreversible so a start queued while it is pending is refused instead of
// restarting members over secrets being swapped.
//
// @ requires acc(s.Mem(), _) && ctx != nil
func (s PrivilegedSystemd) Stop(ctx context.Context, t syspath.Target) error {
	// @ unfold acc(s.Mem(), _)
	return runRoot(ctx, s.Runner, cmdexec.Root(cmdexec.Systemctl, cmdexec.Word("stop"), cmdexec.Word("--job-mode=replace-irreversibly"), t))
}

// Members lists the ConsistsOf members of the protected target.
//
// @ requires acc(s.Mem(), _) && ctx != nil
// @ ensures err == nil ==> forall i int :: { &res[i] } 0 <= i && i < len(res) ==> acc(&res[i])
func (s PrivilegedSystemd) Members(ctx context.Context, t syspath.Target) (res []syspath.Member, err error) {
	// @ unfold acc(s.Mem(), _)
	c := cmdexec.Root(cmdexec.Systemctl, cmdexec.Word("show"), cmdexec.Word("--property=ConsistsOf"), cmdexec.Word("--value"), cmdexec.Word("--"), t).Stdout(cmdexec.Capture)
	output, err := s.Runner.RunRoot(ctx, c)
	if err != nil {
		return nil, err
	}
	if !output.OK() {
		return nil, &StepError{Argv: c.Argv(), Code: output.Code}
	}
	return parseConsistsOf(string(output.Stdout))
}

// StopUnit enqueues an irreversible stop for one member.
//
// @ requires acc(s.Mem(), _) && ctx != nil
func (s PrivilegedSystemd) StopUnit(ctx context.Context, m syspath.Member) error {
	// @ unfold acc(s.Mem(), _)
	return runRoot(ctx, s.Runner, cmdexec.Root(cmdexec.Systemctl, cmdexec.Word("stop"), cmdexec.Word("--job-mode=replace-irreversibly"), cmdexec.Word("--"), m))
}

// MemberActiveState reports ActiveState for a member; only the exact states
// "inactive" and "failed" prove it released its secrets.
//
// @ requires acc(s.Mem(), _) && ctx != nil
func (s PrivilegedSystemd) MemberActiveState(ctx context.Context, m syspath.Member) (string, error) {
	// @ unfold acc(s.Mem(), _)
	c := cmdexec.Root(cmdexec.Systemctl, cmdexec.Word("show"), cmdexec.Word("--property=ActiveState"), cmdexec.Word("--value"), cmdexec.Word("--"), m).Stdout(cmdexec.Capture)
	output, err := s.Runner.RunRoot(ctx, c)
	if err != nil {
		return "", err
	}
	if !output.OK() {
		return "", &StepError{Argv: c.Argv(), Code: output.Code}
	}
	return strings.TrimSpace(string(output.Stdout)), nil
}

// Start asks systemd to activate the transaction target.
//
// @ requires acc(s.Mem(), _) && ctx != nil
func (s PrivilegedSystemd) Start(ctx context.Context, t syspath.Target) error {
	// @ unfold acc(s.Mem(), _)
	c := cmdexec.Root(cmdexec.Systemctl, cmdexec.Word("start"), t)
	res, err := s.Runner.RunRoot(ctx, c)
	if err != nil {
		return err
	}
	if !res.OK() {
		return &StepError{Argv: c.Argv(), Code: res.Code}
	}
	return nil
}
