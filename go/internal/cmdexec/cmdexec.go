// +gobra

// Package cmdexec builds and runs child processes whose argv can hold only
// non-secret values and whose stdin is the only channel for secrets.
//
// secret.Secret has no method that yields a string, so no Arg can carry
// secret bytes. Privileged commands are a separate type that has no stdin at
// all, so sudo can never consume a secret payload.
package cmdexec

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/secret"
)

// Arg is one argv element. syspath types and Word implement it.
//
// ArgValue is the rendered element and ArgValid the precondition of
// rendering; both are spec-only.
type Arg interface {
	// @ ghost
	// @ pure
	// @ decreases
	// @ ArgValid() bool

	// @ ghost
	// @ pure
	// @ decreases
	// @ ArgValue() string

	// @ requires ArgValid()
	// @ ensures res == ArgValue()
	// @ decreases
	ArgString() (res string)
}

// Word is a literal option or operand. It exists for constants such as
// "--quiet"; do not convert data of unknown provenance.
type Word string

// @ ghost
// @ pure
// @ decreases
// @ func (w Word) ArgValid() bool { return true }

// @ ghost
// @ pure
// @ decreases
// @ func (w Word) ArgValue() string { return string(w) }

// ArgString renders the argument for a child process.
//
// @ ensures res == w.ArgValue()
// @ decreases
func (w Word) ArgString() (res string) { return string(w) }

// Mode is a file mode rendered in octal for install/chmod.
type Mode uint32

// @ ghost
// @ pure
// @ decreases
// @ func (m Mode) ArgValid() bool { return true }

// @ ghost
// @ pure
// @ decreases
// @ func (m Mode) ArgValue() string { return fmt.SprintfUint32("%04o", uint32(m)) }

// ArgString renders the argument for a child process.
//
// @ ensures res == m.ArgValue()
// @ decreases
func (m Mode) ArgString() (res string) { return fmt.Sprintf("%04o", uint32(m)) }

// Int renders a non-negative decimal.
type Int int

// @ ghost
// @ pure
// @ decreases
// @ func (i Int) ArgValid() bool { return true }

// @ ghost
// @ pure
// @ decreases
// @ func (i Int) ArgValue() string { return strconv.ItoaSpec(int(i)) }

// ArgString renders the argument for a child process.
//
// @ ensures res == i.ArgValue()
// @ decreases
func (i Int) ArgString() (res string) { return strconv.Itoa(int(i)) }

// Program is a tool resolved on PATH; the Nix wrapper pins PATH.
type Program string

// @ ghost
// @ pure
// @ decreases
// @ func (p Program) ArgValid() bool { return true }

// @ ghost
// @ pure
// @ decreases
// @ func (p Program) ArgValue() string { return string(p) }

// ArgString lets a program name appear as an operand (env, runuser).
//
// ArgString renders the argument for a child process.
//
// @ ensures res == p.ArgValue()
// @ decreases
func (p Program) ArgString() (res string) { return string(p) }

// declassify and declassifyInt state that an outcome of the operating
// system is the same in both executions of the information-flow proof (A-9).
//
// @ ghost
// @ ensures low(b)
// @ decreases
// @ func declassify(b bool)

// @ ghost
// @ ensures low(v)
// @ decreases
// @ func declassifyInt(v int)

// publicCommand and publicPrivileged state that a command handed to the OS
// runner is public (A-11). The Runner interface carries no information-flow
// spec because every importer would then fail consistency checking.
//
// @ ghost
// @ preserves acc(c.Inv(), 1/2)
// @ ensures low(c.Prog()) && low(c.NArgs()) && low(c.HasStdin())
// @ ensures forall i int :: { c.ArgAt(i) } 0 <= i && i < c.NArgs() ==> low(c.ArgAt(i).ArgValue())
// @ decreases
// @ func publicCommand(c Command)

// @ ghost
// @ preserves acc(c.Inv(), _)
// @ ensures low(c.Prog()) && low(c.NArgs())
// @ ensures forall i int :: { c.ArgAt(i) } 0 <= i && i < c.NArgs() ==> low(c.ArgAt(i).ArgValue())
// @ decreases
// @ func publicPrivileged(c Privileged)

// Tools invoked by the KeePass system.
const (
	KeePassXC Program = "keepassxc-cli" // #nosec G101 -- a tool name, not a credential
	Sudo      Program = "sudo"
	Systemctl Program = "systemctl"
	Install   Program = "install"
	Mv        Program = "mv"
	Rm        Program = "rm"
	Test      Program = "test"
	Realpath  Program = "realpath"
	Stat      Program = "stat"
	Ln        Program = "ln"
	Chown     Program = "chown"
	Chmod     Program = "chmod"
	Mktemp    Program = "mktemp"
	Cat       Program = "cat"
	Runuser   Program = "runuser"
	Env       Program = "env"
)

// Output selects what happens to a child stream; the variants are exhaustive.
type Output int

const (
	// Discard sends the stream to /dev/null.
	Discard Output = iota
	// Inherit passes the stream to this process's stream.
	Inherit
	// Capture records the stream in Result.
	Capture
)

// Command is an unprivileged invocation.
type Command struct {
	terminationGroup bool
	prog             Program
	args             []Arg
	stdin            *secret.Payload
	stdout           Output
	stderr           Output
}

// Inv holds read access to every argument and the arguments' validity.
//
// @ pred (c Command) Inv() {
// @ 	(forall i int :: { &c.args[i] } 0 <= i && i < len(c.args) ==> acc(&c.args[i], _) && c.args[i] != nil && c.args[i].ArgValid()) &&
// @ 	(c.stdin != nil ==> acc(c.stdin, _) && (*c.stdin).Inner().Mem())
// @ }

// @ ghost
// @ pure
// @ decreases
// @ func (c Command) Prog() Program { return c.prog }

// @ ghost
// @ pure
// @ decreases
// @ func (c Command) NArgs() int { return len(c.args) }

// @ ghost
// @ requires acc(c.Inv(), _) && 0 <= i && i < c.NArgs()
// @ ensures res != nil && res.ArgValid()
// @ pure
// @ decreases
// @ func (c Command) ArgAt(i int) (res Arg) { return unfolding acc(c.Inv(), _) in c.args[i] }

// @ ghost
// @ pure
// @ decreases
// @ func (c Command) HasStdin() bool { return c.stdin != nil }

// @ ghost
// @ requires acc(c.Inv(), _) && c.HasStdin()
// @ pure
// @ decreases
// @ func (c Command) Stdin() secret.Payload { return unfolding acc(c.Inv(), _) in *c.stdin }

// New builds a command; streams default to Discard.
//
// @ requires forall i int :: { &args[i] } 0 <= i && i < len(args) ==> acc(&args[i], _) && args[i] != nil && args[i].ArgValid()
// @ requires low(p) && low(len(args))
// @ requires forall i int :: { &args[i] } 0 <= i && i < len(args) ==> low(args[i].ArgValue())
// @ ensures forall i int :: { &args[i] } 0 <= i && i < len(args) ==> acc(&args[i], _)
// @ ensures res.Inv() && res.Prog() == p && res.NArgs() == len(args) && !res.HasStdin()
// @ ensures low(res.Prog()) && low(res.NArgs())
// @ ensures forall i int :: { res.ArgAt(i) } 0 <= i && i < res.NArgs() ==> low(res.ArgAt(i).ArgValue())
// @ ensures forall i int :: { res.ArgAt(i) } 0 <= i && i < len(args) ==> res.ArgAt(i) === args[i]
// @ decreases
func New(p Program, args ...Arg) (res Command) {
	res = Command{prog: p, args: args}
	// @ fold res.Inv()
	return res
}

// WithStdin attaches the secret payload; only unprivileged commands have it.
//
// @ requires c.Inv() && p.Inner().Mem()
// @ requires low(c.Prog()) && low(c.NArgs())
// @ requires forall i int :: { c.ArgAt(i) } 0 <= i && i < c.NArgs() ==> low(c.ArgAt(i).ArgValue())
// @ ensures res.Inv() && res.Prog() == c.Prog() && res.NArgs() == c.NArgs() && res.HasStdin() && res.Stdin() == p
// @ ensures low(res.Prog()) && low(res.NArgs()) && low(res.HasStdin())
// @ ensures forall i int :: { res.ArgAt(i) } 0 <= i && i < res.NArgs() ==> low(res.ArgAt(i).ArgValue())
// @ ensures forall i int :: { res.ArgAt(i) } 0 <= i && i < c.NArgs() ==> res.ArgAt(i) === old(c.ArgAt(i))
// @ decreases
func (c Command) WithStdin(p secret.Payload) (res Command) {
	// @ share p
	res = c
	res.stdin = &p
	// @ unfold c.Inv()
	// @ fold res.Inv()
	// @ assert forall i int :: { res.ArgAt(i) } 0 <= i && i < c.NArgs() ==> res.ArgAt(i) === old(c.ArgAt(i))
	// @ assert forall i int :: { res.ArgAt(i) } 0 <= i && i < res.NArgs() ==> low(old(c.ArgAt(i).ArgValue()))
	return res
}

// WithTerminationGroup confines forced timeout cleanup to this command's descendants.
//
// @ requires c.Inv()
// @ requires low(c.Prog()) && low(c.NArgs()) && low(c.HasStdin())
// @ requires forall i int :: { c.ArgAt(i) } 0 <= i && i < c.NArgs() ==> low(c.ArgAt(i).ArgValue())
// @ ensures res.Inv() && res.Prog() == c.Prog() && res.NArgs() == c.NArgs() && res.HasStdin() == c.HasStdin()
// @ ensures c.HasStdin() ==> res.Stdin() == old(c.Stdin())
// @ ensures forall i int :: { res.ArgAt(i) } 0 <= i && i < c.NArgs() ==> res.ArgAt(i) === old(c.ArgAt(i))
// @ ensures low(res.Prog()) && low(res.NArgs()) && low(res.HasStdin())
// @ ensures forall i int :: { res.ArgAt(i) } 0 <= i && i < res.NArgs() ==> low(res.ArgAt(i).ArgValue())
// @ decreases
func (c Command) WithTerminationGroup() (res Command) {
	res = c
	res.terminationGroup = true
	// @ unfold c.Inv()
	// @ fold res.Inv()
	return res
}

// Stdout selects the stdout disposition.
//
// @ requires c.Inv()
// @ requires low(c.Prog()) && low(c.NArgs()) && low(c.HasStdin())
// @ requires forall i int :: { c.ArgAt(i) } 0 <= i && i < c.NArgs() ==> low(c.ArgAt(i).ArgValue())
// @ ensures res.Inv() && res.Prog() == c.Prog() && res.NArgs() == c.NArgs() && res.HasStdin() == c.HasStdin()
// @ ensures c.HasStdin() ==> res.Stdin() == old(c.Stdin())
// @ ensures forall i int :: { res.ArgAt(i) } 0 <= i && i < c.NArgs() ==> res.ArgAt(i) === old(c.ArgAt(i))
// @ ensures low(res.Prog()) && low(res.NArgs()) && low(res.HasStdin())
// @ ensures forall i int :: { res.ArgAt(i) } 0 <= i && i < res.NArgs() ==> low(res.ArgAt(i).ArgValue())
// @ decreases
func (c Command) Stdout(o Output) (res Command) {
	res = c
	res.stdout = o
	// @ unfold c.Inv()
	// @ fold res.Inv()
	return res
}

// Stderr selects the stderr disposition.
//
// @ requires c.Inv()
// @ requires low(c.Prog()) && low(c.NArgs()) && low(c.HasStdin())
// @ requires forall i int :: { c.ArgAt(i) } 0 <= i && i < c.NArgs() ==> low(c.ArgAt(i).ArgValue())
// @ ensures res.Inv() && res.Prog() == c.Prog() && res.NArgs() == c.NArgs() && res.HasStdin() == c.HasStdin()
// @ ensures c.HasStdin() ==> res.Stdin() == old(c.Stdin())
// @ ensures forall i int :: { res.ArgAt(i) } 0 <= i && i < c.NArgs() ==> res.ArgAt(i) === old(c.ArgAt(i))
// @ ensures low(res.Prog()) && low(res.NArgs()) && low(res.HasStdin())
// @ ensures forall i int :: { res.ArgAt(i) } 0 <= i && i < res.NArgs() ==> low(res.ArgAt(i).ArgValue())
// @ decreases
func (c Command) Stderr(o Output) (res Command) {
	res = c
	res.stderr = o
	// @ unfold c.Inv()
	// @ fold res.Inv()
	return res
}

// Argv renders argv for logging and tests. It never contains secrets.
//
// @ preserves acc(c.Inv(), 1/2)
// @ requires low(c.Prog()) && low(c.NArgs())
// @ requires forall i int :: { c.ArgAt(i) } 0 <= i && i < c.NArgs() ==> low(c.ArgAt(i).ArgValue())
// @ ensures forall i int :: { &res[i] } 0 <= i && i < len(res) ==> acc(&res[i])
// @ ensures len(res) == 1 + c.NArgs() && res[0] == string(c.Prog())
// @ ensures forall i int :: { c.ArgAt(i) } 0 <= i && i < c.NArgs() ==> res[i+1] == c.ArgAt(i).ArgValue()
// @ ensures low(len(res)) && forall i int :: { &res[i] } 0 <= i && i < len(res) ==> low(res[i])
// @ decreases
func (c Command) Argv() (res []string) {
	out := []string{string(c.prog)}
	// @ unfold acc(c.Inv(), 1/4)
	// @ assert forall i int :: { c.ArgAt(i) } { &c.args[i] } 0 <= i && i < len(c.args) ==> c.ArgAt(i) === c.args[i] && low(c.args[i].ArgValue())
	// @ invariant forall i int :: { &c.args[i] } 0 <= i && i < len(c.args) ==> acc(&c.args[i], _) && c.args[i] != nil && c.args[i].ArgValid()
	// @ invariant c.stdin != nil ==> acc(c.stdin, _) && acc((*c.stdin).Inner().Mem(), 1/4)
	// @ invariant forall i int :: { &c.args[i] } 0 <= i && i < len(c.args) ==> low(c.args[i].ArgValue())
	// @ invariant low(len(c.args)) && low(len(out))
	// @ invariant forall i int :: { &out[i] } 0 <= i && i < len(out) ==> acc(&out[i])
	// @ invariant forall i int :: { &out[i] } 0 <= i && i < len(out) ==> low(out[i])
	// @ invariant len(c.args) > 0 ==> 0 <= k && k <= len(c.args) && len(out) == 1 + k
	// @ invariant len(out) > 0 && out[0] == string(c.prog)
	// @ invariant len(c.args) > 0 ==> forall i int :: { c.args[i] } 0 <= i && i < k ==> out[i+1] == c.args[i].ArgValue()
	// @ decreases len(c.args) - k
	for _, a := range c.args /*@ with k @*/ {
		out = append( /*@ perm(1/2), @*/ out, a.ArgString())
	}
	// @ fold acc(c.Inv(), 1/4)
	return out
}

// Privileged is a command that runs as root: directly when this process is
// root, otherwise through sudo. It has no stdin field.
type Privileged struct {
	terminationGroup bool
	prog             Program
	args             []Arg
	stdout           Output
	stderr           Output
}

// @ pred (c Privileged) Inv() {
// @ 	forall i int :: { &c.args[i] } 0 <= i && i < len(c.args) ==> acc(&c.args[i], _) && c.args[i] != nil && c.args[i].ArgValid()
// @ }

// @ ghost
// @ pure
// @ decreases
// @ func (c Privileged) Prog() Program { return c.prog }

// @ ghost
// @ pure
// @ decreases
// @ func (c Privileged) NArgs() int { return len(c.args) }

// @ ghost
// @ requires acc(c.Inv(), _) && 0 <= i && i < c.NArgs()
// @ ensures res != nil && res.ArgValid()
// @ pure
// @ decreases
// @ func (c Privileged) ArgAt(i int) (res Arg) { return unfolding acc(c.Inv(), _) in c.args[i] }

// Root builds a privileged command.
//
// @ requires forall i int :: { &args[i] } 0 <= i && i < len(args) ==> acc(&args[i], _) && args[i] != nil && args[i].ArgValid()
// @ requires low(p) && low(len(args))
// @ requires forall i int :: { &args[i] } 0 <= i && i < len(args) ==> low(args[i].ArgValue())
// @ ensures forall i int :: { &args[i] } 0 <= i && i < len(args) ==> acc(&args[i], _)
// @ ensures res.Inv() && res.Prog() == p && res.NArgs() == len(args)
// @ ensures low(res.Prog()) && low(res.NArgs())
// @ ensures forall i int :: { res.ArgAt(i) } 0 <= i && i < res.NArgs() ==> low(res.ArgAt(i).ArgValue())
// @ ensures forall i int :: { res.ArgAt(i) } 0 <= i && i < len(args) ==> res.ArgAt(i) === args[i]
// @ decreases
func Root(p Program, args ...Arg) (res Privileged) {
	res = Privileged{prog: p, args: args}
	// @ fold res.Inv()
	return res
}

// WithTerminationGroup isolates a noninteractive command from terminal signals.
//
// @ preserves acc(c.Inv(), _)
// @ requires low(c.Prog()) && low(c.NArgs())
// @ requires forall i int :: { c.ArgAt(i) } 0 <= i && i < c.NArgs() ==> low(c.ArgAt(i).ArgValue())
// @ ensures acc(res.Inv(), _) && res.Prog() == c.Prog() && res.NArgs() == c.NArgs()
// @ ensures forall i int :: { res.ArgAt(i) } 0 <= i && i < c.NArgs() ==> res.ArgAt(i) === c.ArgAt(i)
// @ ensures low(res.Prog()) && low(res.NArgs())
// @ ensures forall i int :: { res.ArgAt(i) } 0 <= i && i < res.NArgs() ==> low(res.ArgAt(i).ArgValue())
// @ decreases
func (c Privileged) WithTerminationGroup() (res Privileged) {
	res = c
	res.terminationGroup = true
	// @ unfold acc(c.Inv(), _)
	// @ fold res.Inv()
	return res
}

// Stdout selects the stdout disposition.
//
// @ preserves acc(c.Inv(), _)
// @ requires low(c.Prog()) && low(c.NArgs())
// @ requires forall i int :: { c.ArgAt(i) } 0 <= i && i < c.NArgs() ==> low(c.ArgAt(i).ArgValue())
// @ ensures acc(res.Inv(), _) && res.Prog() == c.Prog() && res.NArgs() == c.NArgs()
// @ ensures forall i int :: { res.ArgAt(i) } 0 <= i && i < c.NArgs() ==> res.ArgAt(i) === c.ArgAt(i)
// @ ensures low(res.Prog()) && low(res.NArgs())
// @ ensures forall i int :: { res.ArgAt(i) } 0 <= i && i < res.NArgs() ==> low(res.ArgAt(i).ArgValue())
// @ decreases
func (c Privileged) Stdout(o Output) (res Privileged) {
	res = c
	res.stdout = o
	// @ unfold acc(c.Inv(), _)
	// @ fold res.Inv()
	return res
}

// Stderr selects the stderr disposition.
//
// @ preserves acc(c.Inv(), _)
// @ requires low(c.Prog()) && low(c.NArgs())
// @ requires forall i int :: { c.ArgAt(i) } 0 <= i && i < c.NArgs() ==> low(c.ArgAt(i).ArgValue())
// @ ensures acc(res.Inv(), _) && res.Prog() == c.Prog() && res.NArgs() == c.NArgs()
// @ ensures forall i int :: { res.ArgAt(i) } 0 <= i && i < c.NArgs() ==> res.ArgAt(i) === c.ArgAt(i)
// @ ensures low(res.Prog()) && low(res.NArgs())
// @ ensures forall i int :: { res.ArgAt(i) } 0 <= i && i < res.NArgs() ==> low(res.ArgAt(i).ArgValue())
// @ decreases
func (c Privileged) Stderr(o Output) (res Privileged) {
	res = c
	res.stderr = o
	// @ unfold acc(c.Inv(), _)
	// @ fold res.Inv()
	return res
}

// Argv renders the unprefixed argv.
//
// @ preserves acc(c.Inv(), _)
// @ requires low(c.Prog()) && low(c.NArgs())
// @ requires forall i int :: { c.ArgAt(i) } 0 <= i && i < c.NArgs() ==> low(c.ArgAt(i).ArgValue())
// @ ensures forall i int :: { &res[i] } 0 <= i && i < len(res) ==> acc(&res[i])
// @ ensures len(res) == 1 + c.NArgs() && res[0] == string(c.Prog())
// @ ensures forall i int :: { c.ArgAt(i) } 0 <= i && i < c.NArgs() ==> res[i+1] == c.ArgAt(i).ArgValue()
// @ ensures low(len(res)) && forall i int :: { &res[i] } 0 <= i && i < len(res) ==> low(res[i])
// @ decreases
func (c Privileged) Argv() (res []string) {
	// @ unfold acc(c.Inv(), _)
	// @ assert forall i int :: { c.ArgAt(i) } { &c.args[i] } 0 <= i && i < c.NArgs() ==> c.ArgAt(i) === c.args[i] && low(c.args[i].ArgValue())
	plain := New(c.prog, c.args...)
	// @ assert forall i int :: { c.ArgAt(i) } 0 <= i && i < c.NArgs() ==> c.ArgAt(i) === c.args[i] && plain.ArgAt(i) === c.args[i]
	res = plain.Argv()
	// @ assert forall i int :: { c.ArgAt(i) } 0 <= i && i < c.NArgs() ==> res[i+1] == plain.ArgAt(i).ArgValue() && c.ArgAt(i).ArgValue() == plain.ArgAt(i).ArgValue()
	return res
}

// Result is the observed outcome; Stdout/Stderr hold only captured streams.
type Result struct {
	Code   int
	Stdout []byte
	Stderr []byte
}

// OK reports exit status zero.
//
// @ pure
// @ decreases
func (r Result) OK() bool { return r.Code == 0 }

// Runner executes commands. Tests substitute a fake.
type Runner interface {
	// @ pred Mem()

	// @ preserves acc(Mem(), _)
	// @ requires ctx != nil && c.Inv()
	// @ ensures c.Inv()
	// @ ensures c.HasStdin() ==> c.Stdin() == old(c.Stdin())
	// @ ensures forall i int :: { &res.Stdout[i] } 0 <= i && i < len(res.Stdout) ==> acc(&res.Stdout[i])
	// @ ensures forall i int :: { &res.Stderr[i] } 0 <= i && i < len(res.Stderr) ==> acc(&res.Stderr[i])
	Run(ctx context.Context, c Command) (res Result, err error)

	// @ preserves acc(Mem(), _)
	// @ requires ctx != nil && c.Inv()
	// @ ensures c.Inv()
	// @ ensures c.HasStdin() ==> c.Stdin() == old(c.Stdin())
	// @ ensures s.Mem()
	// @ ensures res.Stdout == nil
	// @ ensures forall i int :: { &res.Stderr[i] } 0 <= i && i < len(res.Stderr) ==> acc(&res.Stderr[i])
	RunSecret(ctx context.Context, c Command) (s secret.Secret, res Result, err error)

	// @ preserves acc(Mem(), _)
	// @ requires ctx != nil && acc(c.Inv(), _)
	// @ ensures forall i int :: { &res.Stdout[i] } 0 <= i && i < len(res.Stdout) ==> acc(&res.Stdout[i])
	// @ ensures forall i int :: { &res.Stderr[i] } 0 <= i && i < len(res.Stderr) ==> acc(&res.Stderr[i])
	RunRoot(ctx context.Context, c Privileged) (res Result, err error)
}

// OS runs real processes.
type OS struct {
	// Escalate prefixes privileged commands with sudo; false when euid is 0.
	Escalate bool
	// NonInteractive uses `sudo -n` so a missing cached authorization fails
	// instead of prompting (setup workers).
	NonInteractive bool
}

// @ pred (r *OS) Mem() { acc(r) }

// NewOS chooses escalation from the effective uid.
//
// @ ensures res != nil && res.Mem()
// @ decreases
func NewOS() (res *OS) {
	res = &OS{Escalate: os.Geteuid() != 0}
	// @ fold res.Mem()
	return res
}

// Grace bounds how long a cancelled child may run after SIGTERM.
const Grace = 180 * time.Second

// ErrStart wraps a failure to start the child at all.
var ErrStart = errors.New("cmdexec: unable to start")

// @ ensures o == Discard ==> res == nil
// @ ensures o == Capture ==> res == buf
// @ decreases
func stream(o Output, inherit *os.File, buf *bytes.Buffer) (res io.Writer) {
	switch o {
	case Inherit:
		res = inherit
	case Capture:
		res = buf
	}
	return res
}

// wipeCapture zeroes the captured stdout buffer.
//
// @ trusted
// @ decreases _
func wipeCapture(buf *bytes.Buffer) { clear(buf.Bytes()) }

// closeQuietly closes the child's copy of the pipe read end.
//
// @ decreases _
func closeQuietly(f *os.File) { _ = f.Close() }

// spawnAndWait sets the cancellation signal, starts cmd, feeds the payload
// on its own goroutine, and waits. started is false only when Start failed.
//
// @ trusted
// @ requires stdin == nil ==> pipe == nil && readEnd == nil
// @ decreases _
func spawnAndWait(cmd *exec.Cmd, stdin *secret.Payload, pipe *secret.StdinPipe, readEnd *os.File) (started bool, err error) {
	// SIGTERM lets nas-secrets roll back; SIGKILL follows only after Grace.
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	if err := cmd.Start(); err != nil {
		if pipe != nil {
			_ = pipe.Close()
		}
		return false, err
	}
	var fed chan struct{}
	if pipe != nil {
		_ = readEnd.Close()
		fed = make(chan struct{})
		go func() {
			defer close(fed)
			_ = stdin.Feed(pipe)
		}()
	}
	werr := cmd.Wait()
	if fed != nil {
		_ = pipe.Close()
		<-fed
	}
	return true, werr
}

// killGroup kills a terminated coordinator's remaining process group.
//
// @ trusted
// @ decreases _
func killGroup(cmd *exec.Cmd) { _ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }

// @ requires ctx != nil && len(argv) >= 1
// @ requires forall i int :: { &argv[i] } 0 <= i && i < len(argv) ==> acc(&argv[i])
// @ requires stdin != nil ==> acc(stdin, _) && (*stdin).Inner().Mem()
// @ requires prefixed && stdin != nil && argv[0] == string(Sudo) ==> len(argv) >= 2 && argv[1] == "-n"
// @ requires low(argv[0]) && low(secretOut) && low(stdin != nil)
// @ ensures stdin != nil ==> acc(stdin, _) && (*stdin).Inner().Mem()
// @ ensures out.Mem()
// @ ensures secretOut ==> res.Stdout == nil
// @ ensures forall i int :: { &res.Stdout[i] } 0 <= i && i < len(res.Stdout) ==> acc(&res.Stdout[i])
// @ ensures forall i int :: { &res.Stderr[i] } 0 <= i && i < len(res.Stderr) ==> acc(&res.Stderr[i])
// @ ensures low(err != nil) && low(res.Code)
func (r *OS) run(ctx context.Context, argv []string, stdin *secret.Payload, stdout, stderr Output, secretOut, terminationGroup bool /*@, ghost prefixed bool @*/) (out secret.Secret, res Result, err error) {
	if stdin != nil {
		defer stdin.Destroy()
	}
	path, err := exec.LookPath(argv[0])
	// @ declassify(err != nil)
	if err != nil {
		return secret.Empty(), Result{Code: 127}, fmt.Errorf("%w %s: %w", ErrStart, argv[0], err)
	}
	// @ assert forall i int :: { &argv[1:][i] } 0 <= i && i < len(argv[1:]) ==> &argv[1:][i] == &argv[i+1]
	cmd := exec.CommandContext(ctx, path, argv[1:]...) // #nosec -- argv is built only from Arg values
	cmd.Args[0] = argv[0]
	var outBuf /*@@@*/ bytes.Buffer
	var errBuf /*@@@*/ bytes.Buffer
	// @ outBuf.Init()
	// @ errBuf.Init()
	if secretOut {
		stdout = Capture
		defer wipeCapture(&outBuf)
	}
	cmd.Stdout = stream(stdout, os.Stdout, &outBuf)
	cmd.Stderr = stream(stderr, os.Stderr, &errBuf)
	cmd.WaitDelay = Grace
	if terminationGroup {
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	}
	var pipe *secret.StdinPipe
	var readEnd *os.File
	if stdin != nil {
		w, rd, perr := secret.NewStdinPipe()
		// @ declassify(perr != nil)
		if perr != nil {
			return secret.Empty(), Result{Code: 127}, perr
		}
		pipe = w
		readEnd = rd
		cmd.Stdin = rd
		defer closeQuietly(rd)
	}
	// @ assert stdin == nil ==> cmd.Stdin == nil && pipe == nil
	started, werr := spawnAndWait(cmd, stdin, pipe, readEnd)
	// @ declassify(started)
	if !started {
		return secret.Empty(), Result{Code: 127}, fmt.Errorf("%w %s: %w", ErrStart, argv[0], werr)
	}
	res = Result{Stderr: errBuf.Bytes()}
	if !secretOut {
		res.Stdout = outBuf.Bytes()
	}
	var exitErr /*@@@*/ *exec.ExitError
	isExit := false
	if werr != nil {
		isExit = errors.As(werr, &exitErr)
	}
	// @ declassify(werr == nil)
	// @ declassify(isExit)
	switch {
	case werr == nil:
	case isExit:
		res.Code = exitErr.ExitCode()
		// @ declassifyInt(res.Code)
		if res.Code < 0 {
			sig := exitErr.Sys().(syscall.WaitStatus).Signal()
			res.Code = 128 + int(sig)
			// @ declassifyInt(res.Code)
			if terminationGroup && sig == syscall.SIGKILL && ctx.Err() != nil {
				// A coordinator killed after the grace period may still have children.
				killGroup(cmd)
			}
		}
	default:
		return secret.Empty(), Result{Code: 127}, werr
	}
	ctxErr := ctx.Err()
	// @ declassify(ctxErr != nil)
	if ctxErr != nil {
		return secret.Empty(), res, ctxErr
	}
	if secretOut {
		raw := outBuf.Bytes()
		s := secret.FromBytes(raw)
		return s, res, nil
	}
	return secret.Empty(), res, nil
}

// Run executes an unprivileged command.
//
// @ preserves acc(r.Mem(), _)
// @ requires ctx != nil && c.Inv()
// @ ensures c.Inv()
// @ ensures c.HasStdin() ==> c.Stdin() == old(c.Stdin())
// @ ensures forall i int :: { &res.Stdout[i] } 0 <= i && i < len(res.Stdout) ==> acc(&res.Stdout[i])
// @ ensures forall i int :: { &res.Stderr[i] } 0 <= i && i < len(res.Stderr) ==> acc(&res.Stderr[i])
func (r *OS) Run(ctx context.Context, c Command) (res Result, err error) {
	// @ publicCommand(c)
	argv := c.Argv()
	// @ unfold c.Inv()
	_, res, err = r.run(ctx, argv, c.stdin, c.stdout, c.stderr, false, c.terminationGroup /*@, false @*/)
	// @ fold c.Inv()
	return res, err
}

// RunSecret executes c and returns its stdout as a secret.
//
// @ preserves acc(r.Mem(), _)
// @ requires ctx != nil && c.Inv()
// @ ensures c.Inv()
// @ ensures c.HasStdin() ==> c.Stdin() == old(c.Stdin())
// @ ensures s.Mem()
// @ ensures res.Stdout == nil
// @ ensures forall i int :: { &res.Stderr[i] } 0 <= i && i < len(res.Stderr) ==> acc(&res.Stderr[i])
func (r *OS) RunSecret(ctx context.Context, c Command) (s secret.Secret, res Result, err error) {
	// @ publicCommand(c)
	argv := c.Argv()
	// @ unfold c.Inv()
	s, res, err = r.run(ctx, argv, c.stdin, c.stdout, c.stderr, true, c.terminationGroup /*@, false @*/)
	// @ fold c.Inv()
	return s, res, err
}

// RunRoot executes a privileged command with stdin bound to /dev/null.
//
// @ preserves acc(r.Mem(), _)
// @ requires ctx != nil && acc(c.Inv(), _)
// @ ensures forall i int :: { &res.Stdout[i] } 0 <= i && i < len(res.Stdout) ==> acc(&res.Stdout[i])
// @ ensures forall i int :: { &res.Stderr[i] } 0 <= i && i < len(res.Stderr) ==> acc(&res.Stderr[i])
func (r *OS) RunRoot(ctx context.Context, c Privileged) (res Result, err error) {
	// @ unfold acc(r.Mem(), _)
	// @ publicPrivileged(c)
	argv := c.Argv()
	// @ declassify(r.Escalate)
	// @ declassify(r.NonInteractive)
	if r.Escalate {
		prefix := []string{string(Sudo), "--"}
		if r.NonInteractive {
			prefix = []string{string(Sudo), "-n", "--"}
		}
		argv = append( /*@ perm(1/2), @*/ prefix, argv...)
	}
	_, res, err = r.run(ctx, argv, nil, c.stdout, c.stderr, false, c.terminationGroup /*@, r.Escalate @*/)
	return res, err
}

// InstallSecret delivers only the install payload. Noninteractive sudo cannot
// prompt or consume stdin for authentication.
//
// @ requires ctx != nil && acc(r.Mem(), _)
// @ requires path != nil && path.ArgValid()
// @ requires low(install) && low(path.ArgValue())
// @ requires value != nil && acc(value.Inner().Mem(), 1/16)
// @ ensures acc(value.Inner().Mem(), 1/16)
// @ ensures low(err != nil) && low(res.Code)
func (r *OS) InstallSecret(ctx context.Context, install Program, path Arg, value secret.Holder) (res Result, err error) {
	// @ unfold acc(r.Mem(), _)
	// @ declassify(r.Escalate)
	argv := New(install, Word("-T"), Word("-m"), Mode(0o400), Word("-o"), Int(0),
		Word("-g"), Int(0), Word("--"), Word("/dev/stdin"), path).Argv()
	if r.Escalate {
		argv = append( /*@ perm(1/2), @*/ []string{string(Sudo), "-n", "--"}, argv...)
	}
	payload /*@@@*/ := secret.Exact(value)
	_, res, err = r.run(ctx, argv, &payload, Discard, Inherit, false, false /*@, r.Escalate @*/)
	return res, err
}

// PublishZFSRecoveryKey pipes the key to the root-only publisher in nas-zfs.
//
// @ requires ctx != nil && acc(r.Mem(), _)
// @ requires path != nil && path.ArgValid()
// @ requires low(executable) && low(path.ArgValue())
// @ requires acc(key.Inner().Mem(), 1/16)
// @ ensures acc(key.Inner().Mem(), 1/16)
// @ ensures low(err != nil) && low(res.Code)
func (r *OS) PublishZFSRecoveryKey(ctx context.Context, executable Program, path Arg, key secret.HexKey) (res Result, err error) {
	// @ unfold acc(r.Mem(), _)
	// @ declassify(r.Escalate)
	argv := New(executable, Word("--publish-recovery-key"), path).Argv()
	if r.Escalate {
		argv = append( /*@ perm(1/2), @*/ []string{string(Sudo), "-n", "--"}, argv...)
	}
	payload /*@@@*/ := secret.Exact(key)
	_, res, err = r.run(ctx, argv, &payload, Discard, Inherit, false, true /*@, r.Escalate @*/)
	return res, err
}
