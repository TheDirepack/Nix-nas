package osupdate

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/TheDirepack/Nix-nas/go/internal/opjournal"
	"github.com/TheDirepack/Nix-nas/go/internal/osupdaterule"
)

const activationTimeout = 10 * time.Minute

// deploy validates the source and, with --apply, runs the update.
func (u *updater) deploy() error {
	err := u.deployReviewed()
	if err != nil && u.ctx.Err() != nil && exitCode(err) != exitRollbackFailed {
		return context.Cause(u.ctx)
	}
	return err
}

func (u *updater) deployReviewed() error {
	if err := requireCommands("git", "nix", "nixos-rebuild", "nix-env", "systemctl", "zfs", "zpool", "sha256sum", "ip", "ss", "firewall-cmd", "runuser", "psql", "pg_dump"); err != nil {
		return err
	}
	checkout, err := u.openCheckout()
	if err != nil {
		return err
	}
	if checkout.top != "" {
		if dirty, err := u.dirty(); err != nil {
			return err
		} else if dirty {
			return errors.New("Refusing to deploy a dirty Git working tree.")
		}
	}
	var from source
	if u.opts.sync {
		from, err = u.fetch(checkout)
	} else {
		from, err = u.reviewed(checkout)
	}
	if err != nil {
		return err
	}
	deployed := false
	if u.opts.apply {
		deployed, err = u.apply(from)
		if errors.Is(err, errDeclined) {
			return nil
		}
	} else {
		_, err = u.build(from)
	}
	if err != nil {
		return err
	}
	if u.opts.sync {
		if err := u.promote(from.revision); err != nil {
			return err
		}
	}
	switch {
	case u.opts.apply && !deployed:
		u.say("The candidate already runs and is persistent. Nothing was activated.")
	case u.opts.apply:
		u.say("Deployment complete. Reboot remains a separate administrator decision.")
	case u.opts.sync:
		u.say("Approved source synchronized and validated. No services or generations were changed.")
	default:
		u.say("Build complete. No files, pins, services, or generations were changed.")
	}
	return nil
}

var errDeclined = errors.New("the operator declined the update")

func (u *updater) confirmByOperator(from source) error {
	if u.opts.nonInteractive {
		return nil
	}
	name := from.revision
	if name == "" {
		name = u.directory
	}
	fmt.Fprintf(u.stderr, "Build and deploy the reviewed candidate %s? [y/N] ", name)
	answer, err := bufio.NewReader(u.stdin).ReadString('\n')
	if err != nil && !(errors.Is(err, io.EOF) && answer != "") {
		return errors.New("No answer; nothing was deployed.")
	}
	if answer = strings.ToLower(strings.TrimSpace(answer)); answer != "y" {
		return errDeclined
	}
	return nil
}

// transaction is one update from the journal to its end.
type transaction struct {
	*updater
	journal *opjournal.OperationJournal
	from    source

	previousSystem string
	// previousLink is the text of the profile link. It names the generation to
	// return to: "the one before" may be one that an administrator had left.
	previousLink    string
	previousProfile string
	candidate       string
	snapshot        string
	// database is the dump of the Authentik database, migrated the version of its
	// tables.
	database, migrated string
}

// apply deploys the source. deployed is false when the candidate already was
// the running and persistent system.
func (u *updater) apply(from source) (deployed bool, err error) {
	left, err := u.leftover()
	if err != nil {
		return false, err
	}
	u.protected = u.unitActive(protectedTarget)
	if !u.protected && !u.opts.allowInactive {
		return false, errors.New("Protected services are stopped. Unlock KeePassXC and run nas-secrets activate, or pass --allow-inactive-protected-stack.")
	}
	if err := u.confirmByOperator(from); err != nil {
		return false, err
	}
	if err := u.admit(); err != nil {
		return false, err
	}
	if left != nil {
		if left.left == osupdaterule.Unconfirmed {
			// admit has just checked the system locally.
			u.say("Checking the system of the interrupted update from outside...")
			if err := u.externalProbe(true); err != nil {
				return false, err
			}
			// The answer is about this system, not about the next candidate.
			u.kept = false
		}
		if err := left.close(); err != nil {
			return false, err
		}
	}
	t := &transaction{
		updater: u, from: from,
		previousSystem:  resolve(u.CurrentSystem),
		previousProfile: resolve(u.SystemProfile),
	}
	t.previousLink, _ = os.Readlink(u.SystemProfile)
	fingerprint := from.revision
	if fingerprint == "" {
		fingerprint = from.flake
	}
	t.journal, err = opjournal.Open(u.Journal, workflow, fingerprint, map[string]any{
		"revision":        from.revision,
		"source":          u.directory,
		"previousSystem":  t.previousSystem,
		"previousProfile": t.previousProfile,
		"previousLink":    t.previousLink,
	})
	if err != nil {
		return false, err
	}
	return t.execute()
}

// leftover judges an update that did not end. It refuses a new one on a system
// that is neither the previous one nor the candidate.
func (u *updater) leftover() (*record, error) {
	left, err := open(u.Paths)
	if err != nil || left == nil {
		return nil, err
	}
	u.waitForActivation()
	if left, err = open(u.Paths); err != nil || left == nil {
		return nil, err
	}
	if !osupdaterule.Admits(left.left) {
		return nil, errors.New("Refusing to apply. " + left.Reason)
	}
	if left.Reason != "" {
		u.warn("%s", left.Reason)
	}
	return left, nil
}

// admit refuses before any change: a system that already fails the check would
// roll back every candidate.
func (u *updater) admit() error {
	if err := u.externalProbe(false); err != nil {
		return err
	}
	var err error
	if u.protected {
		if err := u.settled(); err != nil {
			return err
		}
		err = u.recordBroken()
	}
	if err == nil {
		err = u.checkHealth()
	}
	if err != nil {
		return fmt.Errorf("Refusing to apply: this system already fails the check that decides about a rollback. Repair the problem first: %w", err)
	}
	return nil
}

// execute runs the steps in the order that osupdaterule gives.
func (t *transaction) execute() (deployed bool, err error) {
	var failure error
	for step := osupdaterule.Validate; ; {
		switch step {
		case osupdaterule.Finished:
			// The candidate is healthy and persistent. Nothing after this point
			// is a reason to roll it back.
			if err := t.journal.Complete(nil); err != nil {
				t.warn("WARNING: the update succeeded, but its journal could not be closed: %v", err)
			}
			t.pruneSnapshots()
			return true, nil
		case osupdaterule.Stopped, osupdaterule.Recovery:
			return false, failure
		case osupdaterule.Rollback:
			failure = t.rollback(failure)
			step = osupdaterule.Next(step, exitCode(failure) != exitRollbackFailed)
			continue
		case osupdaterule.Validate, osupdaterule.Capture, osupdaterule.Apply, osupdaterule.Verify,
			osupdaterule.Persist, osupdaterule.Confirm:
		}
		name := stepName(step)
		// A step runs only after the journal on the disk names it.
		err := t.journal.StartStep(name)
		if err == nil {
			err = t.perform(step)
		}
		if err == nil && t.ctx.Err() != nil {
			err = context.Cause(t.ctx)
		}
		if err == nil {
			err = t.journal.CompleteStep(name, nil)
			if step == osupdaterule.Confirm {
				t.note(err)
				err = nil
			}
		}
		if err == nil && step == osupdaterule.Validate && t.candidate == t.previousSystem && t.candidate == t.previousProfile {
			return false, t.journal.Complete(nil)
		}
		if err != nil {
			failure = err
		}
		step = osupdaterule.Next(step, err == nil)
		if step == osupdaterule.Stopped {
			t.recordFailure(err)
			t.note(t.journal.Cancel())
		}
	}
}

// note reports a journal that could not be written while something more
// important goes on. The next start then finds an interrupted update.
func (t *transaction) note(err error) {
	if err != nil {
		t.warn("WARNING: the journal of the update could not be written: %v", err)
	}
}

func (t *transaction) recordFailure(failure error) {
	if name := text(t.journal.Document(), "currentStep"); name != "" {
		t.note(t.journal.FailStep(name, failure.Error(), false))
		return
	}
	t.note(t.journal.Fail(failure.Error(), false))
}

func (t *transaction) perform(step osupdaterule.Step) error {
	switch step {
	case osupdaterule.Validate:
		candidate, err := t.build(t.from)
		if err != nil {
			return err
		}
		t.candidate = candidate
		return t.journal.SetField(fieldCandidate, candidate)
	case osupdaterule.Capture:
		return t.capture()
	case osupdaterule.Apply:
		t.say("Temporarily activating the candidate generation...")
		if err := t.activate("test"); err != nil {
			return err
		}
		return t.restartProtected()
	case osupdaterule.Verify:
		return t.check()
	case osupdaterule.Persist:
		t.say("Health checks passed; making the generation persistent.")
		if err := t.activate("switch"); err != nil {
			return err
		}
		if resolve(t.SystemProfile) != t.candidate {
			return errors.New("The persistent system profile is not the candidate")
		}
		return nil
	case osupdaterule.Confirm:
		return t.check()
	case osupdaterule.Rollback, osupdaterule.Finished, osupdaterule.Stopped, osupdaterule.Recovery:
	}
	return fmt.Errorf("step %d cannot be performed", step)
}

// activate uses the system that was built and checked. Nothing is evaluated
// again, so the activated system is the one of the verified revision.
func (t *transaction) activate(action string) error {
	if err := t.updater.run("nixos-rebuild", action, "--store-path", t.candidate); err != nil {
		return err
	}
	if resolve(t.CurrentSystem) != t.candidate {
		return errors.New("The running system is not the candidate")
	}
	return nil
}

func (t *transaction) check() error {
	if err := t.checkHealth(); err != nil {
		return err
	}
	return t.externalProbe(true)
}

func (t *transaction) restartProtected() error {
	if !t.protected {
		return nil
	}
	return t.updater.run("systemctl", "restart", protectedTarget)
}

func (t *transaction) capture() error {
	if t.previousSystem == "" || t.previousProfile == "" || t.previousLink == "" {
		return errors.New("The existing persistent system profile is missing or unreadable; refusing activation without a rollback baseline.")
	}
	// A failed update keeps its copies, so make room here as well.
	t.pruneSnapshots()
	identity := sha256.Sum256([]byte(t.from.flake))
	base := filepath.Join(t.stateRoot, fmt.Sprintf("pre-activation-%d-%s", time.Now().Unix(), hex.EncodeToString(identity[:6])))
	t.say("Copying the Authentik database...")
	if err := t.dumpDatabase(base + ".pgdump"); err != nil {
		if t.protected {
			return err
		}
		t.warn("WARNING: the Authentik database cannot be copied. A rollback leaves it as it is: %v", err)
	}
	if !t.protected {
		t.warn("WARNING: the NAS is locked, so its settings cannot be captured. A rollback leaves them as they are.")
		return nil
	}
	t.say("Capturing the settings of applications, CopyParty and the network...")
	snapshot := base + ".tar.gz"
	if err := t.quiet(filepath.Join(t.CurrentSystem, "sw/bin/nas-state"), "export", snapshot, "--include-sensitive"); err != nil {
		return err
	}
	if info, err := os.Stat(snapshot); err != nil || info.Size() == 0 {
		return errors.New("Pre-activation state snapshot is empty.")
	}
	t.snapshot = snapshot
	return t.journal.SetField(fieldSnapshot, snapshot)
}

func (u *updater) pruneSnapshots() {
	for _, kind := range []string{".tar.gz", ".pgdump"} {
		paths, _ := filepath.Glob(filepath.Join(u.stateRoot, "pre-activation-*"+kind))
		// The names hold the time of the copy in seconds.
		slices.Sort(paths)
		for len(paths) > u.retain {
			if err := os.Remove(paths[0]); err != nil {
				u.warn("WARNING: %v", err)
			}
			paths = paths[1:]
		}
	}
}

// waitForActivation waits for an activation that outlives its caller:
// nixos-rebuild runs it in a unit of its own.
func (u *updater) waitForActivation() bool {
	deadline := time.Now().Add(activationTimeout)
	for busyState(u.unitState("nixos-rebuild-switch-to-configuration.service")) {
		if time.Now().After(deadline) || u.pause() != nil {
			return false
		}
	}
	return true
}

// rollback returns to the previous system after failure. It returns failure
// itself, or an error with exitRollbackFailed when it was incomplete.
func (t *transaction) rollback(failure error) error {
	t.warn("%v", failure)
	restore := t.shield()
	defer restore()
	t.warn("Deployment failed; reversing the update")

	name := stepName(osupdaterule.Rollback)
	t.recordFailure(failure)
	journal, err := opjournal.Open(t.Journal, workflow, t.fingerprint(), nil)
	if err == nil {
		t.journal = journal
		err = journal.StartStep(name)
	}
	t.note(err)

	problems := t.reverse()
	if len(problems) == 0 {
		t.note(t.journal.CompleteStep(name, nil))
		t.note(t.journal.Cancel())
		return &exitError{exitCode(failure), "The update was rolled back. The previous system runs."}
	}
	reason := strings.Join(problems, "; ")
	t.note(t.journal.FailStep(name, reason, true))
	return &exitError{exitRollbackFailed, "Automatic rollback was incomplete: " + reason}
}

func (t *transaction) fingerprint() string {
	return text(t.journal.Document(), "fingerprint")
}

// reverse undoes what the update changed and goes on after a failure, so that
// as much as possible returns.
func (t *transaction) reverse() (problems []string) {
	try := func(what string, err error) {
		if err != nil {
			t.warn("%s: %v", what, err)
			problems = append(problems, what)
		}
	}
	if !t.waitForActivation() {
		problems = append(problems, "the activation of the candidate did not end")
	}
	// Compare the text of the link: a switch that failed before it moved the
	// profile must not take the profile back a generation.
	if link, _ := os.Readlink(t.SystemProfile); link != t.previousLink {
		generation := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(t.previousLink), "system-"), "-link")
		try("nixos generation rollback failed",
			t.updater.run("nix-env", "--profile", t.SystemProfile, "--switch-generation", generation))
	}
	// The previous Authentik starts with the activation, so its tables come
	// first, unless the candidate broke PostgreSQL itself.
	var broken error
	if t.database != "" {
		if _, broken = t.migrations(); broken == nil {
			try("Authentik database restore failed", t.restoreDatabase())
		}
	}
	try("old generation activation failed",
		t.updater.run(filepath.Join(t.previousSystem, "bin/switch-to-configuration"), "switch"))
	if broken != nil {
		try("Authentik database restore failed", t.restoreDatabase())
	}
	if resolve(t.SystemProfile) != t.previousProfile {
		problems = append(problems, "persistent system profile was not restored to "+t.previousProfile)
	}
	if t.database != "" {
		// The outpost, which guards the unlock page, stops with Authentik.
		try("Authentik start failed", t.updater.run("systemctl", "start", "authentik.service", "authentik-worker.service", "nas-authentik-proxy-outpost.service"))
	}
	if t.snapshot != "" {
		try("settings restore failed", t.restoreSettings())
	}
	try("protected stack restart failed", t.restartProtected())
	if t.database != "" {
		// The restore of the database stopped these. A locked NAS needs its page.
		try("Caddy start failed", t.updater.run("systemctl", "start", "caddy.service", "nas-caddy-select.path"))
	}
	return problems
}

func (t *transaction) restoreSettings() error {
	tool := filepath.Join(t.previousSystem, "sw/bin/nas-state")
	if _, err := os.Stat(tool); err != nil {
		tool = filepath.Join(t.CurrentSystem, "sw/bin/nas-state")
	}
	hostname, err := os.Hostname()
	if err != nil {
		return err
	}
	return t.updater.run(tool, "restore", t.snapshot, "--apply", "--confirm-host", hostname,
		"--allow-partial", "--include-sensitive", "--restore-absence", "--allow-network-disconnect")
}

// shield protects the rollback from the cause of the failure. A lost terminal
// or another signal must not end it, nor the programs that it starts, which
// inherit the ignored signals. The returned function restores the output.
func (t *transaction) shield() (restore func()) {
	signal.Ignore(syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM, syscall.SIGPIPE)
	t.ctx = context.Background()
	terminal, ok := t.stderr.(*os.File)
	if !ok || !t.terminal {
		return func() {}
	}
	path := filepath.Join(t.stateRoot, "rollback.log")
	log, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600) // #nosec G304 -- fixed name in the state directory of root
	if err != nil {
		t.warn("WARNING: %v", err)
		return func() {}
	}
	// A program that cannot write to a closed terminal could stop halfway.
	t.warn("Deployment failed. The rollback writes to %s", path)
	stdout := t.stdout
	t.stdout, t.stderr = log, log
	return func() {
		t.stdout, t.stderr = stdout, terminal
		_ = log.Close()
	}
}

func isTerminal(stream any) bool {
	file, ok := stream.(*os.File)
	if !ok {
		return false
	}
	_, err := unix.IoctlGetTermios(int(file.Fd()), unix.TCGETS) // #nosec G115 -- a descriptor fits int
	return err == nil
}
