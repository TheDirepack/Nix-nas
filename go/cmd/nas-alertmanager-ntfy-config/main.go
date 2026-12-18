// Command nas-alertmanager-ntfy-config renders the alertmanager-ntfy runtime
// credentials from the activated ntfy secret files.
package main

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"

	"github.com/TheDirepack/Nix-nas/go/internal/hardening"
	"github.com/TheDirepack/Nix-nas/go/internal/privfile"
	"github.com/TheDirepack/Nix-nas/go/internal/secret"
)

const (
	topicPath    = "/run/nas-secrets/observability/ntfy-topic"
	passwordPath = "/run/nas-secrets/observability/ntfy-admin-password" // #nosec G101 -- a path to the secret, not the secret
	outputPath   = "/run/nas-alertmanager-ntfy/config.yml"

	// maxInput is one byte beyond the longest accepted value so an oversize
	// file is rejected by the format check instead of being truncated into
	// validity.
	maxInput = 4097
)

func main() {
	if err := hardening.DisableDumps(); err != nil {
		fmt.Fprintln(os.Stderr, "nas-alertmanager-ntfy-config: unable to disable process dumps:", err)
		os.Exit(1)
	}
	unix.Umask(0o077)
	if err := run(topicPath, passwordPath, outputPath); err != nil {
		fmt.Fprintln(os.Stderr, "nas-alertmanager-ntfy-config:", err)
		os.Exit(1)
	}
}

// readPrivate reads a regular file owned by the caller with no group or other
// permission, through the descriptor privfile checked.
func readPrivate(path, label string) (res secret.Secret, err error) {
	file, err := privfile.Open(path, os.Geteuid())
	if err != nil {
		switch problem, _ := privfile.ProblemOf(err); problem {
		case privfile.CannotOpen:
			return secret.Secret{}, fmt.Errorf("unable to open %s without following symlinks: %w", label, errors.Unwrap(err))
		case privfile.CannotStat:
			return secret.Secret{}, errors.Unwrap(err)
		case privfile.NotRegular:
			return secret.Secret{}, fmt.Errorf("%s must be a regular file", label)
		case privfile.WrongOwner:
			return secret.Secret{}, fmt.Errorf("%s must be owned by the invoking user", label)
		case privfile.UntrustedParent:
			return secret.Secret{}, fmt.Errorf("the directory of %s must be owned by root or the invoking user and not writable by group or other", label)
		case privfile.GroupOrOther:
			return secret.Secret{}, fmt.Errorf("%s must not be accessible by group or other users", label)
		}
		return secret.Secret{}, fmt.Errorf("%s must not be accessible by group or other users", label)
	}
	defer file.Close()
	buf := make([]byte, maxInput)
	n, err := io.ReadFull(file, buf)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		clear(buf)
		return secret.Secret{}, err
	}
	value := secret.FromBytes(buf[:n])
	clear(buf)
	return value, nil
}

// render builds the document. Both inputs are restricted to alphabets that
// need no JSON escaping, which makes the output valid JSON and YAML.
func render(password secret.Atom, topic secret.NtfyTopic) secret.Secret {
	return secret.Join(
		secret.Lit(`{"ntfy": {"auth": {"basic": {"password": "`), password,
		secret.Lit(`", "username": "admin"}}, "notification": {"topic": "`), topic,
		secret.Lit("\"}}}\n"),
	)
}

func run(topicFile, passwordFile, out string) (err error) {
	rawTopic, err := readPrivate(topicFile, "ntfy topic")
	if err != nil {
		return err
	}
	defer rawTopic.Destroy()
	topic, err := secret.NewNtfyTopic(rawTopic)
	if err != nil {
		return errors.New("ntfy topic has an invalid format")
	}
	rawPassword, err := readPrivate(passwordFile, "ntfy password")
	if err != nil {
		return err
	}
	defer rawPassword.Destroy()
	password, err := secret.NewAtom(rawPassword, "ntfy password", 20, 4096)
	if err != nil {
		return errors.New("ntfy password has an invalid format")
	}
	doc := render(password, topic)
	defer doc.Destroy()
	return publish(out, doc)
}

// publish atomically replaces out with a 0400 file inside a 0700 directory.
func publish(out string, doc secret.Secret) (err error) {
	dir, name := filepath.Split(out)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0o700); err != nil { // #nosec G302 -- a directory needs the owner execute bit to be traversed
		return err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	tmp := ".config." + rand.Text()
	complete := false
	defer func() {
		if !complete {
			_ = root.Remove(tmp)
		}
	}()
	if err := secret.WriteNewPrivateFile(root, tmp, doc); err != nil {
		return err
	}
	if err := root.Chmod(tmp, 0o400); err != nil {
		return err
	}
	f, err := root.Open(tmp)
	if err != nil {
		return err
	}
	err = f.Sync()
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if err := root.Rename(tmp, name); err != nil {
		return err
	}
	complete = true
	d, err := os.Open(dir) // #nosec G304 -- dir is the fixed output directory of the generated config
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
