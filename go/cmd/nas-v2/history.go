package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/desiredstate"
	"github.com/TheDirepack/Nix-nas/go/internal/documentrule"
	"github.com/TheDirepack/Nix-nas/go/internal/inputrule"
	"github.com/TheDirepack/Nix-nas/go/internal/nativerule"
	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
)

const (
	appliedRef         = "refs/nas/applied"
	previousAppliedRef = "refs/nas/previous-applied"
	desiredRef         = "refs/heads/main"
	recordMessage      = "Update Managed Services V2 desired state"
	restoreMessage     = "Automatic rollback to last applied Managed Services V2 state"
)

func (history desiredHistory) bootstrapFiles() desiredstate.Files {
	return desiredstate.Files{desiredstate.SingleName(history.authority): []byte("schemaVersion: 3\nservices: {}\n")}
}

type desiredHistory struct {
	authority, repository, git string
}

func (history desiredHistory) gitCommand(ctx context.Context, repository bool, input []byte, args ...string) (out []byte, status int, err error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	options := []string{
		"--no-replace-objects",
		"-c", "core.hooksPath=/dev/null",
		"-c", "user.name=Nix NAS",
		"-c", "user.email=nix-nas@localhost",
		"-c", "commit.gpgSign=false",
	}
	if repository {
		options = append(options, "--git-dir="+history.repository)
	}
	command := exec.CommandContext(ctx, history.git, append(options, []string(args)...)...) // #nosec G204 G702 -- Nix pins Git; commands use fixed refs and validated revisions
	for _, entry := range os.Environ() {
		if !strings.HasPrefix(entry, "GIT_") {
			command.Env = append(command.Env, entry)
		}
	}
	command.Env = append(command.Env, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_TERMINAL_PROMPT=0")
	command.Stdin = bytes.NewReader(input)
	var stdout, stderr bytes.Buffer
	command.Stdout, command.Stderr = &stdout, &stderr
	err = command.Run()
	if err != nil {
		var exit *exec.ExitError
		if ctx.Err() == nil && errors.As(err, &exit) && exit.ExitCode() >= 0 {
			return nil, exit.ExitCode(), fmt.Errorf("Git %s failed: %.4000s", args[0], strings.TrimSpace(stderr.String()))
		}
		return nil, -1, fmt.Errorf("unable to run Git %s: %w", args[0], err)
	}
	return stdout.Bytes(), 0, nil
}

func (history desiredHistory) execute(ctx context.Context, input []byte, args ...string) ([]byte, error) {
	out, _, err := history.gitCommand(ctx, true, input, []string(args)...)
	return out, err
}

func (history desiredHistory) ensureRepository(ctx context.Context) error {
	info, err := os.Lstat(history.repository)
	if err == nil {
		head, headErr := os.Lstat(filepath.Join(history.repository, "HEAD"))
		if !info.IsDir() || headErr != nil || !head.Mode().IsRegular() {
			return errors.New("history path is not a real Git repository")
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(history.repository), 0o750); err != nil {
		return err
	}
	// An interrupted init must not leave a directory that no later apply accepts.
	staging := history.repository + ".new"
	if err := os.RemoveAll(staging); err != nil {
		return err
	}
	_, _, err = history.gitCommand(ctx, false, nil, "init", "--bare", "--initial-branch=main", "--", staging)
	if err != nil {
		return err
	}
	if err := os.Chmod(staging, 0o750); err != nil { // #nosec G302 -- private history has group traversal and no access for others
		return err
	}
	return os.Rename(staging, history.repository)
}

func historyObject(output []byte) (string, error) {
	object := strings.TrimSpace(string(output))
	if !inputrule.Revision(object) {
		return "", errors.New("Git did not return a valid object ID")
	}
	return object, nil
}

func (history desiredHistory) revision(ctx context.Context, ref string) (string, error) {
	if ref != "HEAD" && ref != desiredRef && ref != appliedRef && ref != previousAppliedRef && !inputrule.Revision(ref) {
		return "", fmt.Errorf("invalid Git revision %q", ref)
	}
	out, status, err := history.gitCommand(ctx, true, nil, "rev-parse", "--verify", "-q", "--end-of-options", ref+"^{commit}")
	if status == 1 {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return historyObject(out)
}

func nullRevision(value string) *string {
	if value == "" {
		return nil
	}
	return &value
}

func (history desiredHistory) snapshot(ctx context.Context, commit string) (desiredstate.Files, error) {
	if !inputrule.Revision(commit) {
		return nil, fmt.Errorf("invalid Git revision %q", commit)
	}
	listing, err := history.execute(ctx, nil, "ls-tree", "-z", commit)
	if err != nil {
		return nil, err
	}
	files := desiredstate.Files{}
	for _, entry := range strings.Split(strings.TrimSuffix(string(listing), "\x00"), "\x00") {
		header, name, named := strings.Cut(entry, "\t")
		object, regular := strings.CutPrefix(header, "100644 blob ")
		if !named || !regular || !inputrule.Revision(object) || filepath.Base(name) != name || len(files) == documentrule.MaxAuthorityFiles {
			return nil, fmt.Errorf("Git revision %s is not a desired-state snapshot", commit)
		}
		if files[name], err = history.execute(ctx, nil, "cat-file", "blob", object); err != nil {
			return nil, err
		}
	}
	return files, nil
}

func (history desiredHistory) tree(ctx context.Context, files desiredstate.Files) (string, error) {
	var listing strings.Builder
	for _, name := range slices.Sorted(maps.Keys(files)) {
		hashed, err := history.execute(ctx, files[name], "hash-object", "-w", "--stdin")
		if err != nil {
			return "", err
		}
		blob, err := historyObject(hashed)
		if err != nil {
			return "", err
		}
		fmt.Fprintf(&listing, "100644 blob %s\t%s\x00", blob, name)
	}
	made, err := history.execute(ctx, []byte(listing.String()), "mktree", "-z")
	if err != nil {
		return "", err
	}
	return historyObject(made)
}

func (history desiredHistory) commit(ctx context.Context, tree, parent, message string) (string, error) {
	if strings.TrimSpace(message) == "" {
		return "", errors.New("history commit message must not be empty")
	}
	args := []string{"commit-tree", tree, "-m", message}
	if parent != "" {
		args = append(args, "-p", parent)
	}
	made, err := history.execute(ctx, nil, args...)
	if err != nil {
		return "", err
	}
	return historyObject(made)
}

func (history desiredHistory) update(ctx context.Context, edits ...string) error {
	payload := "start\n" + strings.Join(edits, "\n") + "\nprepare\ncommit\n"
	_, err := history.execute(ctx, []byte(payload), "update-ref", "--stdin")
	return err
}

func updateHistoryRef(ref, next, previous string) string {
	if previous == "" {
		return "create " + ref + " " + next
	}
	if next == "" {
		return "delete " + ref + " " + previous
	}
	return "update " + ref + " " + next + " " + previous
}

func (history desiredHistory) bootstrap(ctx context.Context) (map[string]any, error) {
	applied, err := history.revision(ctx, appliedRef)
	if err != nil {
		return nil, err
	}
	if applied != "" {
		return map[string]any{"ok": true, "created": false, "applied": applied}, nil
	}
	head, err := history.revision(ctx, desiredRef)
	if err != nil {
		return nil, err
	}
	if head != "" {
		return nil, errors.New("history has desired revisions but no applied revision; refusing to invent a first-boot rollback target")
	}
	tree, err := history.tree(ctx, history.bootstrapFiles())
	if err != nil {
		return nil, err
	}
	revision, err := history.commit(ctx, tree, "", "Managed Services V2 bootstrap baseline")
	if err != nil {
		return nil, err
	}
	if err := history.update(ctx, updateHistoryRef(desiredRef, revision, ""), updateHistoryRef(appliedRef, revision, "")); err != nil {
		return nil, err
	}
	return map[string]any{"ok": true, "created": true, "applied": revision}, nil
}

func (history desiredHistory) record(ctx context.Context, message string) (map[string]any, error) {
	current, err := desiredstate.Read(history.authority)
	if err != nil {
		return nil, err
	}
	return history.recordSnapshot(ctx, current.Files, message)
}

func (history desiredHistory) recordSnapshot(ctx context.Context, files desiredstate.Files, message string) (map[string]any, error) {
	head, err := history.revision(ctx, desiredRef)
	if err != nil {
		return nil, err
	}
	if head != "" {
		previous, err := history.snapshot(ctx, head)
		if err != nil {
			return nil, err
		}
		if previous.Equal(files) {
			return map[string]any{"ok": true, "changed": false, "head": head, "authority": history.authority}, nil
		}
	}
	tree, err := history.tree(ctx, files)
	if err != nil {
		return nil, err
	}
	next, err := history.commit(ctx, tree, head, message)
	if err != nil {
		return nil, err
	}
	if err := history.update(ctx, updateHistoryRef(desiredRef, next, head)); err != nil {
		return nil, err
	}
	return map[string]any{"ok": true, "changed": true, "head": next, "authority": history.authority}, nil
}

func (history desiredHistory) mark(ctx context.Context, requested string) (map[string]any, error) {
	desired := requested
	if desired == "" {
		desired = "HEAD"
	}
	verified, err := history.revision(ctx, desired)
	if err != nil {
		return nil, err
	}
	if verified == "" {
		return nil, errors.New("cannot mark an unknown desired-state revision as applied")
	}
	applied, err := history.revision(ctx, appliedRef)
	if err != nil {
		return nil, err
	}
	previous, err := history.revision(ctx, previousAppliedRef)
	if err != nil {
		return nil, err
	}
	// A repeated mark for the same revision must retain the earlier rollback target.
	if applied == verified && previous != "" {
		return map[string]any{"ok": true, "applied": applied, "previousApplied": nullRevision(previous)}, nil
	}
	edits := []string{updateHistoryRef(appliedRef, verified, applied)}
	if applied != "" || previous != "" {
		edits = append(edits, updateHistoryRef(previousAppliedRef, applied, previous))
	}
	if err := history.update(ctx, edits...); err != nil {
		return nil, err
	}
	return map[string]any{"ok": true, "applied": verified, "previousApplied": nullRevision(applied)}, nil
}

func (history desiredHistory) clear(ctx context.Context) (map[string]any, error) {
	previous, err := history.revision(ctx, previousAppliedRef)
	if err == nil && previous != "" {
		err = history.update(ctx, updateHistoryRef(previousAppliedRef, "", previous))
	}
	return map[string]any{"ok": true, "cleared": nullRevision(previous)}, err
}

// matches reports whether the authority has exactly the bytes of a commit.
func (history desiredHistory) matches(ctx context.Context, commit string) (bool, error) {
	committed, err := history.snapshot(ctx, commit)
	if err != nil {
		return false, err
	}
	live, err := desiredstate.Read(history.authority)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return err == nil && committed.Equal(live.Files), err
}

func (history desiredHistory) acknowledge(ctx context.Context, commit, pending string) (map[string]any, error) {
	current, err := history.matches(ctx, commit)
	if err != nil {
		return nil, err
	}
	// The marker has content when an application source changed. That is not
	// part of the revision, so another apply has to look at it.
	marker, err := statefile.Read(pending, false)
	if err != nil {
		return nil, err
	}
	if current && len(marker) == 0 {
		if err := statefile.Remove(pending); err != nil {
			return nil, err
		}
	}
	return map[string]any{"ok": true, "current": current, "pending": pending, "commit": commit}, nil
}

type historyRefs struct {
	desired, applied, previous string
}

func (history desiredHistory) readRefs(ctx context.Context) (historyRefs, error) {
	head, headErr := history.revision(ctx, desiredRef)
	applied, appliedErr := history.revision(ctx, appliedRef)
	previous, previousErr := history.revision(ctx, previousAppliedRef)
	return historyRefs{desired: head, applied: applied, previous: previous}, errors.Join(headErr, appliedErr, previousErr)
}

// restore returns the authority to the last applied revision. The result says
// in retry whether another apply can do better than the failed one. attempted
// is the digest of the files that the failed apply read. An edit that did not
// compile has no revision, so its files are kept next to the restored ones.
func (history desiredHistory) restore(ctx context.Context, failed, attempted, message string) (map[string]any, error) {
	applied, err := history.revision(ctx, appliedRef)
	if err != nil {
		return nil, err
	}
	if applied == "" {
		return nil, errors.New("no last-applied desired-state revision exists")
	}
	current, err := desiredstate.Read(history.authority)
	if err != nil {
		return nil, err
	}
	head, err := history.revision(ctx, desiredRef)
	if err != nil {
		return nil, err
	}
	refused := false
	if failed != "" {
		failedSnapshot, err := history.snapshot(ctx, failed)
		if err != nil {
			return nil, err
		}
		if !failedSnapshot.Equal(current.Files) {
			if current.Revision() != attempted {
				return map[string]any{"ok": true, "changed": false, "superseded": true, "retry": true, "failedCommit": failed,
					"restoredFrom": nil, "applied": applied, "head": nullRevision(head)}, nil
			}
			refused = true
		}
	}
	previous, err := history.revision(ctx, previousAppliedRef)
	if err != nil {
		return nil, err
	}
	target := applied
	if !refused && failed == applied && previous != "" {
		target = previous
	}
	snapshot, err := history.snapshot(ctx, target)
	if err != nil {
		return nil, err
	}
	if !refused && failed == applied && previous == "" {
		// The files are the ones that worked before, so the cause lies elsewhere.
		return map[string]any{"ok": true, "changed": false, "superseded": false, "retry": false, "failedCommit": failed,
			"restoredFrom": applied, "head": nullRevision(head)}, nil
	}
	committed, err := history.snapshot(ctx, head)
	if err != nil {
		return nil, err
	}
	next := head
	if !committed.Equal(snapshot) {
		tree, err := history.tree(ctx, snapshot)
		if err != nil {
			return nil, err
		}
		next, err = history.commit(ctx, tree, head, message)
		if err != nil {
			return nil, err
		}
	}
	changed := !current.Files.Equal(snapshot)
	rejected := []string{}
	if changed {
		if rejected, err = current.SetAside(snapshot); err != nil {
			return nil, err
		}
	}
	restored := current
	if changed {
		if restored, err = current.Replace(snapshot); err != nil {
			return nil, err
		}
	}
	var edits []string
	if next != head {
		edits = append(edits, updateHistoryRef(desiredRef, next, head))
	}
	if target != applied {
		edits = append(edits, updateHistoryRef(appliedRef, target, applied))
	}
	if previous != "" {
		edits = append(edits, updateHistoryRef(previousAppliedRef, "", previous))
	}
	if len(edits) != 0 {
		if err := history.update(ctx, edits...); err != nil {
			// Git can commit the transaction before the coordinator sees its exit.
			check, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			refs, inspectErr := history.readRefs(check)
			switch {
			case inspectErr != nil:
				return nil, errors.Join(err, inspectErr)
			case refs == (historyRefs{desired: next, applied: target}):
			case refs == (historyRefs{desired: head, applied: applied, previous: previous}):
				if changed {
					_, undoErr := restored.Replace(current.Files)
					err = errors.Join(err, undoErr)
				}
				return nil, err
			default:
				return nil, errors.Join(err, errors.New("history refs changed during rollback"))
			}
		}
	}
	return map[string]any{"ok": true, "changed": changed || next != head, "superseded": false,
		"retry": changed || next != head || target != applied, "failedCommit": nullRevision(failed), "rejected": rejected,
		"restoredFrom": target, "head": next}, nil
}

func (history desiredHistory) status(ctx context.Context) (map[string]any, error) {
	if _, err := os.Lstat(history.repository); errors.Is(err, os.ErrNotExist) {
		return map[string]any{"ok": true, "initialized": false, "desired": nil, "applied": nil}, nil
	}
	desired, err := history.revision(ctx, "HEAD")
	if err != nil {
		return nil, err
	}
	applied, err := history.revision(ctx, appliedRef)
	return map[string]any{"ok": true, "initialized": true, "desired": nullRevision(desired),
		"applied": nullRevision(applied), "inSync": desired != "" && desired == applied}, err
}

// historyRequest is one action on the history. LockFD names an inherited lock of
// the authority, or -1.
type historyRequest struct {
	Action, Commit, Failed, Attempted, Message, Pending string
	LockFD                                              int
}

func (history desiredHistory) perform(ctx context.Context, request historyRequest) (map[string]any, error) {
	switch request.Action {
	case "status":
		return history.status(ctx)
	case "matches":
		// The caller holds the authority lock across its own use of the answer.
		current, err := history.matches(ctx, request.Commit)
		if err == nil && !current {
			err = errors.New("the desired authority differs from the revision")
		}
		return map[string]any{"ok": true, "commit": request.Commit}, err
	case "bootstrap", "init", "record", "mark-applied", "restore-applied", "clear-previous-applied", "ack-pending":
	default:
		return nil, errors.New("invalid history action")
	}
	lock, err := desiredstate.Lock(history.authority, request.LockFD)
	if err != nil {
		return nil, err
	}
	defer lock.Close()
	if err := history.ensureRepository(ctx); err != nil {
		return nil, err
	}
	switch request.Action {
	case "init":
		return map[string]any{"ok": true}, nil
	case "bootstrap":
		return history.bootstrap(ctx)
	case "record":
		if request.Message == "" {
			request.Message = recordMessage
		}
		return history.record(ctx, request.Message)
	case "mark-applied":
		return history.mark(ctx, request.Commit)
	case "restore-applied":
		if request.Message == "" {
			request.Message = restoreMessage
		}
		return history.restore(ctx, request.Failed, request.Attempted, request.Message)
	case "clear-previous-applied":
		return history.clear(ctx)
	case "ack-pending":
		return history.acknowledge(ctx, request.Commit, request.Pending)
	default:
		return nil, errors.New("invalid history action")
	}
}

func runHistory(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	var versions desiredHistory
	var request historyRequest
	flags := flag.NewFlagSet("history", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.StringVar(&versions.authority, "authority", documentrule.DefaultAuthority, "desired-state authority")
	flags.StringVar(&versions.repository, "repository", "/var/lib/nas-control/config-history.git", "bare Git history repository")
	flags.StringVar(&versions.git, "git-bin", "git", "Git executable")
	flags.StringVar(&request.Commit, "commit", "", "revision to mark or acknowledge")
	flags.StringVar(&request.Failed, "failed-commit", "", "revision that failed reconciliation")
	flags.StringVar(&request.Attempted, "attempted", "", "digest of the files that failed reconciliation")
	flags.StringVar(&request.Message, "message", "", "commit message")
	flags.StringVar(&request.Pending, "pending", "", "reconciliation pending marker")
	flags.IntVar(&request.LockFD, "lock-fd", -1, "inherited authority lock descriptor")
	if flags.Parse(args) != nil || flags.NArg() == 0 {
		return 2
	}
	request.Action = flags.Arg(0)
	if flags.Parse(flags.Args()[1:]) != nil || flags.NArg() != 0 {
		return 2
	}
	for _, path := range []string{versions.authority, versions.repository} {
		if !filepath.IsAbs(path) || filepath.Clean(path) == "/" || !nativerule.SafeDirectiveValue(path) {
			fmt.Fprintln(stderr, "invalid V2 history path")
			return 2
		}
	}
	if request.Action == "ack-pending" && (request.Commit == "" || !filepath.IsAbs(request.Pending) || !nativerule.SafeDirectiveValue(request.Pending)) {
		fmt.Fprintln(stderr, "ack-pending requires --commit and --pending")
		return 2
	}
	result, err := versions.perform(ctx, request)
	if err == nil {
		err = json.NewEncoder(stdout).Encode(result)
	}
	if err != nil {
		fmt.Fprintf(stderr, "nas-v2 history: %v\n", err)
		return 1
	}
	return 0
}
