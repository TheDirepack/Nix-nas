package osupdate

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// checkout is the configuration of the administrator. top is empty when it is
// an unpacked release instead of a Git repository.
type checkout struct {
	directory string
	top       string
	below     string
}

// source is what one update builds.
type source struct {
	// revision is empty for an unpacked release.
	revision string
	// flake names exactly that revision for Nix.
	flake string
}

func (u *updater) git(args ...string) (string, error) {
	return u.output("git", u.gitArgs(args)...)
}

func (u *updater) gitArgs(args []string) []string {
	return append([]string{"-C", u.directory, "-c", "core.hooksPath=/dev/null"}, args...)
}

// askGit is git for a question whose failure is an answer.
func (u *updater) askGit(args ...string) (string, error) { return u.ask("git", u.gitArgs(args)...) }

func (u *updater) openCheckout() (checkout, error) {
	directory, err := filepath.EvalSymlinks(u.directory)
	if err != nil {
		return checkout{}, err
	}
	u.directory = directory
	if _, err := u.askGit("rev-parse", "--is-inside-work-tree"); err != nil {
		return checkout{directory: directory}, nil
	}
	top, err := u.git("rev-parse", "--show-toplevel")
	if err != nil {
		return checkout{}, err
	}
	below, err := u.git("rev-parse", "--show-prefix")
	return checkout{directory, top, strings.TrimSuffix(below, "/")}, err
}

// flake names one revision of the repository. Nix reads it from the Git
// objects, so a change of the working tree or of a branch after the check of
// the signature cannot reach the build.
func (c checkout) flake(revision string) string {
	if c.top == "" {
		return c.directory
	}
	query := "rev=" + revision + "&shallow=1"
	if c.below != "" {
		query += "&dir=" + url.PathEscape(c.below)
	}
	return (&url.URL{Scheme: "git+file", Path: c.top, RawQuery: query}).String()
}

func (u *updater) dirty() (bool, error) {
	changes, err := u.git("status", "--porcelain", "--untracked-files=normal")
	return changes != "", err
}

// reviewed is the source of an update without --sync.
func (u *updater) reviewed(c checkout) (source, error) {
	if c.top == "" {
		if _, err := os.Stat(filepath.Join(c.directory, "MANIFEST.sha256")); err == nil {
			cmd := u.command(u.ctx, "sha256sum", "--check", "MANIFEST.sha256")
			cmd.Dir = c.directory
			if err := u.finish(cmd, cmd.Run()); err != nil {
				return source{}, err
			}
		}
		return source{flake: c.flake("")}, nil
	}
	revision, err := u.git("rev-parse", "HEAD")
	return source{revision, c.flake(revision)}, err
}

func (u *updater) upstream() string {
	name, err := u.askGit("rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{upstream}")
	if err != nil {
		return ""
	}
	return name
}

// fetch returns the newest revision of the upstream branch once a trusted key
// vouches for it. The active checkout stays as it is.
func (u *updater) fetch(c checkout) (source, error) {
	if c.top == "" {
		return source{}, errors.New("--sync requires a Git checkout.")
	}
	upstream := u.upstream()
	if upstream == "" {
		return source{}, errors.New("The current branch has no configured upstream.")
	}
	remote, branch, ok := strings.Cut(upstream, "/")
	if !ok || remote == "" || branch == "" {
		return source{}, errors.New("Unable to resolve the configured Git upstream: " + upstream)
	}
	if err := u.requireAuthenticatedRemote(remote); err != nil {
		return source{}, err
	}
	u.say("Fetching approved updates from %s without advancing the active checkout...", upstream)
	if _, err := u.git("fetch", "--prune", "--tags", "--force", remote, branch); err != nil {
		return source{}, err
	}
	revision, err := u.git("rev-parse", "FETCH_HEAD^{commit}")
	if err != nil {
		return source{}, err
	}
	if _, err := u.askGit("merge-base", "--is-ancestor", "HEAD", revision); err != nil {
		return source{}, errors.New("Approved update is not a fast-forward descendant of the active revision.")
	}
	if err := u.verifySignature(revision); err != nil {
		return source{}, err
	}
	return source{revision, c.flake(revision)}, nil
}

// requireAuthenticatedRemote refuses the transports that Git accepts although
// they do not prove which server answered.
func (u *updater) requireAuthenticatedRemote(remote string) error {
	address, err := u.git("remote", "get-url", remote)
	if err != nil {
		return err
	}
	for _, scheme := range []string{"http://", "git://", "ftp://", "ftps://"} {
		if strings.HasPrefix(address, scheme) {
			return errors.New("The update remote must use https:// or ssh.")
		}
	}
	if strings.Contains(address, "::") {
		return errors.New("The update remote must use https:// or ssh.")
	}
	return nil
}

// verifySignature accepts the commit itself, or a tag on it, when an allowed
// key signed it. The list of keys comes from the running system, never from the
// fetched revision or the configuration of the repository.
func (u *updater) verifySignature(revision string) error {
	if u.allowedSigners == "" {
		u.warn("nas.update.allowedSigners is empty: the author of this update is not verified.")
		return nil
	}
	verify := []string{
		"-c", "gpg.ssh.allowedSignersFile=" + u.allowedSigners, "-c", "gpg.ssh.program=ssh-keygen",
		"-c", "gpg.minTrustLevel=fully", "-c", "gpg.program=false",
		"-c", "gpg.openpgp.program=false", "-c", "gpg.x509.program=false",
	}
	if _, err := u.askGit(append(verify, "verify-commit", revision)...); err == nil {
		return nil
	}
	tags, err := u.git("tag", "--points-at", revision)
	if err != nil {
		return err
	}
	for _, tag := range strings.Fields(tags) {
		if _, err := u.askGit(append(verify, "verify-tag", tag)...); err == nil {
			return nil
		}
	}
	return fmt.Errorf("Refusing update %s: no key in nas.update.allowedSigners signed it or a tag on it.", revision)
}

// promote advances the active checkout to the revision that was validated.
func (u *updater) promote(revision string) error {
	u.say("Promoting the validated source revision into the active checkout.")
	_, err := u.git("merge", "--ff-only", revision)
	if err != nil && u.opts.apply {
		u.warn("The new system runs, but its source could not be promoted: %s changed during the update. Merge %s there.", u.directory, revision)
	}
	return err
}

// machineInput names the settings of this machine, which the source does not
// hold. A configuration of the administrator's own may have none.
func (u *updater) machineInput() ([]string, error) {
	if _, err := os.Stat(u.machine); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	return []string{"--override-input", "machine", "path:" + u.machine}, nil
}

// build builds the source without activation and returns the system.
func (u *updater) build(from source) (string, error) {
	u.say("Evaluating reviewed flake inputs without modifying flake.lock...")
	machine, err := u.machineInput()
	if err != nil {
		return "", err
	}
	raw, err := u.output("nix", append([]string{"flake", "metadata", "--json", "--no-write-lock-file", from.flake}, machine...)...)
	if err != nil {
		return "", err
	}
	if from.revision != "" {
		var metadata struct {
			Revision string `json:"revision"`
		}
		if err := json.Unmarshal([]byte(raw), &metadata); err != nil {
			return "", fmt.Errorf("Unable to read the revision that Nix evaluates: %w", err)
		}
		if metadata.Revision != from.revision {
			return "", fmt.Errorf("Nix evaluates revision %q instead of the checked revision %s.", metadata.Revision, from.revision)
		}
	}
	u.say("Building without activation...")
	// The link keeps the candidate from garbage collection until the next build.
	directory := filepath.Join(u.stateRoot, "build")
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return "", err
	}
	result := filepath.Join(directory, "result")
	if err := os.RemoveAll(result); err != nil {
		return "", err
	}
	cmd := u.command(u.ctx, "nixos-rebuild", append([]string{"build", "--flake", from.flake + "#" + u.configuration, "--show-trace"}, machine...)...)
	cmd.Dir = directory
	if err := u.finish(cmd, cmd.Run()); err != nil {
		return "", err
	}
	system, err := filepath.EvalSymlinks(result)
	if err != nil {
		return "", err
	}
	return system, u.checkApplications(system)
}

// checkApplications refuses a candidate that would not accept the application
// files, because every managed service would stop at its activation.
func (u *updater) checkApplications(system string) error {
	for _, desired := range u.desiredState {
		if _, err := os.Stat(desired); err != nil {
			continue
		}
		u.say("Checking the application files against the candidate...")
		return u.quiet(filepath.Join(system, "sw/bin/nas-v2"), "validate", "--sources", "--spec", desired,
			"--schema", filepath.Join(system, "etc/nas-control/managed-services-v3.schema.json"))
	}
	return nil
}
