package history

import (
	"bytes"
	"context"
	"errors"
	"fmt"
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
)

func (history History) gitCommand(ctx context.Context, repository bool, input []byte, args ...string) (out []byte, status int, err error) {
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
		options = append(options, "--git-dir="+history.Repository)
	}
	command := exec.CommandContext(ctx, history.Git, append(options, []string(args)...)...) // #nosec G204 G702 -- Nix pins Git; commands use fixed refs and validated revisions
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

func (history History) execute(ctx context.Context, input []byte, args ...string) ([]byte, error) {
	out, _, err := history.gitCommand(ctx, true, input, []string(args)...)
	return out, err
}

func (history History) EnsureRepository(ctx context.Context) error {
	info, err := os.Lstat(history.Repository)
	if err == nil {
		head, headErr := os.Lstat(filepath.Join(history.Repository, "HEAD"))
		if !info.IsDir() || headErr != nil || !head.Mode().IsRegular() {
			return errors.New("history path is not a real Git repository")
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(history.Repository), 0o750); err != nil {
		return err
	}
	// An interrupted init must not leave a directory that no later apply accepts.
	staging := history.Repository + ".new"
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
	return os.Rename(staging, history.Repository)
}

func historyObject(output []byte) (string, error) {
	object := strings.TrimSpace(string(output))
	if !inputrule.Revision(object) {
		return "", errors.New("Git did not return a valid object ID")
	}
	return object, nil
}

func (history History) revision(ctx context.Context, ref string) (string, error) {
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

func NullRevision(value string) *string {
	if value == "" {
		return nil
	}
	return &value
}

func (history History) snapshot(ctx context.Context, commit string) (desiredstate.Files, error) {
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

func (history History) tree(ctx context.Context, files desiredstate.Files) (string, error) {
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

func (history History) commit(ctx context.Context, tree, parent, message string) (string, error) {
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

func (history History) update(ctx context.Context, edits ...string) error {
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
