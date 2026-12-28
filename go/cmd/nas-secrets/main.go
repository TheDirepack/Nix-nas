// +gobra

// Command nas-secrets activates KeePassXC-backed runtime secrets.
package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/cmdexec"
	"github.com/TheDirepack/Nix-nas/go/internal/config"
	"github.com/TheDirepack/Nix-nas/go/internal/hardening"
	"github.com/TheDirepack/Nix-nas/go/internal/lineio"
	"github.com/TheDirepack/Nix-nas/go/internal/nassecrets"
	"github.com/TheDirepack/Nix-nas/go/internal/txn"
)

// configEnv names the Nix-rendered settings file; the wrapper sets it.
const configEnv = "NAS_SECRETS_CONFIG"

/*@
pred umaskSet() { true }
@*/

func main() {
	if err := hardening.DisableDumps(); err != nil {
		fmt.Fprintln(os.Stderr, "nas-secrets: unable to disable process dumps:", err)
		os.Exit(1)
	}
	os.Exit(int(run()))
}

// @ ensures umaskSet()
// @ decreases
func setPrivateUmask() {
	syscall.Umask(0o077)
	// @ fold umaskSet()
}

// loadSettings is reached only for a known command without extra arguments.
//
// @ requires acc(umaskSet(), _)
// @ requires known && argc <= 2
// @ ensures err == nil ==> res != nil && acc(res, _) && (res.KeyFile != nil ==> acc(res.KeyFile, _))
// @ ensures err == nil ==> res.Database.IsClean() && res.SecretRoot.IsClean() && res.RuntimeRoot.IsClean() && res.LockFile.IsClean() && res.SetupState.IsClean() && res.StorageRecord.IsClean() && res.AuthentikCredentialDir.IsClean() && res.AuthentikRuntimeEnvironmentFile.IsClean() && res.AuthentikUnlockedEnvironmentFile.IsClean() && res.AuthentikRuntimeOutpostTokenFile.IsClean() && res.AuthentikAPITokenFile.IsClean() && res.AuthentikRuntimeAPITokenFile.IsClean() && res.OperationRunner.IsClean()
func loadSettings( /*@ ghost known bool, ghost argc int @*/ ) (res *config.Settings, err error) {
	return config.Load(os.Getenv(configEnv))
}

// @ requires hardening.DumpsDisabled()
func run() txn.Exit {
	setPrivateUmask()
	args := os.Args
	// @ os.ArgsMem()
	name := ""
	if len(args) > 1 {
		name = args[1]
	}
	if name == "--help" || name == "-h" || name == "help" {
		fmt.Println(nassecrets.Usage)
		return nassecrets.ExitOK
	}
	cmd, ok := nassecrets.ParseCommand(name)
	if !ok || len(args) > 2 {
		fmt.Fprintln(os.Stderr, nassecrets.Usage)
		return nassecrets.ExitUsage
	}
	settings, err := loadSettings( /*@ ok, len(args) @*/ )
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return nassecrets.ExitFailure
	}
	coordinated := cmd.Coordinated()
	// @ ghost entered := !coordinated
	if coordinated {
		if code, done := enterCoordinator(settings, name); done {
			return code
		}
		// @ ghost entered = true
	}
	// @ assert entered
	ctx, cancel := context.WithCancelCause(context.Background())
	defer stopContext(cancel)
	forwardSignals(cancel)
	runner := cmdexec.NewOS()
	runner.KeePassAsOwner(settings.Database.Dir().String())
	var outcome io.Writer
	output := io.Writer(os.Stdout)
	if name == "activate-stdin-report" {
		outcome = os.Stdout
		output = discardWriter{}
	}
	// @ unfold acc(runner.Mem(), _)
	app := &nassecrets.App{
		S:         settings,
		R:         runner,
		In:        lineio.NewStdin(os.Stdin),
		Out:       output,
		Err:       os.Stderr,
		Outcome:   outcome,
		HTTP:      &http.Client{Timeout: 2 * time.Second},
		Escalates: runner.Escalate,
		UID:       os.Getuid(),
		GID:       os.Getgid(),
	}
	// @ fold app.Inv()
	// @ fold app.StdinMem()
	return app.Run(ctx, cmd)
}

// @ requires cancel != nil && cancel implements context.CancelCauseSpec
func stopContext(cancel context.CancelCauseFunc) {
	var cause error
	cancel(cause) /*@ as context.CancelCauseSpec @*/
}

// forwardSignals cancels ctx with a *SignalExit cause on HUP, INT or TERM.
//
// @ trusted
// @ decreases _
func forwardSignals(cancel context.CancelCauseFunc) {
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		for s := range signals {
			cancel(signalExit(s))
		}
	}()
}

// @ ensures res != nil && res.ErrorMem()
// @ decreases
func signalExit(s os.Signal) (res *nassecrets.SignalExit) {
	code := nassecrets.ExitTerminate
	switch s {
	case syscall.SIGHUP:
		code = nassecrets.ExitHangup
	case syscall.SIGINT:
		code = nassecrets.ExitInterrupt
	}
	res = &nassecrets.SignalExit{Code: code}
	// @ fold res.ErrorMem()
	return res
}

// enterCoordinator re-executes under nas-operation-run unless a coordinator
// token is already present, in which case it validates the inherited lock.
//
// @ requires acc(s, _)
// @ ensures !done ==> code == 0
func enterCoordinator(s *config.Settings, name string) (code txn.Exit, done bool) {
	runner := s.OperationRunner.String()
	st, err := os.Stat(runner) // #nosec G703 -- the coordinator path is operator configuration, executed only if executable
	executable := false
	if err == nil {
		executable = st.Mode()&0o111 != 0
	}
	if !executable {
		fmt.Fprintf(os.Stderr, "NAS operation coordinator is unavailable: %s\n", runner)
		return nassecrets.ExitFailure, true
	}
	if os.Getenv("NAS_OPERATION_COORDINATION_TOKEN") != "" {
		c := exec(runner, "--validate-current", "--class", "secrets", "--class", "runtime")
		if c != 0 {
			return c, true
		}
		return 0, false
	}
	self, err := os.Executable()
	if err != nil {
		fmt.Fprintf(os.Stderr, "nas-secrets cannot locate itself: %v\n", err)
		return nassecrets.ExitFailure, true
	}
	if err := syscall.Exec(runner, coordinatorArgs(runner, self, name), os.Environ()); err != nil { // #nosec -- runner is the pinned coordinator
		fmt.Fprintf(os.Stderr, "NAS operation coordinator is unavailable: %v\n", err)
	}
	return nassecrets.ExitFailure, true
}

// @ ensures forall i int :: { &res[i] } 0 <= i && i < len(res) ==> acc(&res[i])
// @ ensures name == "activate-stdin" || name == "activate-stdin-report" ==> len(res) == 11 && res[7] == "--forward-termination" && res[8] == "--"
// @ ensures name != "activate-stdin" && name != "activate-stdin-report" ==> len(res) == 10 && res[7] == "--"
// @ ensures len(res) >= 10 && res[0] == runner && res[len(res)-2] == self && res[len(res)-1] == name
// @ decreases
func coordinatorArgs(runner, self, name string) (res []string) {
	args := []string{runner, "--action", "nas-secrets:" + name, "--class", "secrets", "--class", "runtime"}
	if name == "activate-stdin" || name == "activate-stdin-report" {
		args = append( /*@ perm(1/2), @*/ args, "--forward-termination")
	}
	return append( /*@ perm(1/2), @*/ args, "--", self, name)
}

type discardWriter struct{}

// @ decreases
func (discardWriter) Write(p []byte) (n int, err error) {
	return len(p), nil
}
