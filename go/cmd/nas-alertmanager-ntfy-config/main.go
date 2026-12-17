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
	"github.com/TheDirepack/Nix-nas/go/internal/secret"
)

const (
	topicPath    = "/run/nas-secrets/observability/ntfy-topic"
	passwordPath = "/run/nas-secrets/observability/ntfy-admin-password" // #nosec G101 -- a path, not a credential
	outputPath   = "/run/nas-alertmanager-ntfy/config.yml"

	// maxInput is one byte beyond the longest accepted value so an oversize
	// file is rejected by the format check instead of being truncated into
	// validity.
	maxInput = 4097
)

const usageLine = "usage: nas-alertmanager-ntfy-config [-h]"

// rejectArguments handles a command line before any secret is opened. The
// command reads fixed paths, so -h and --help print usage and exit 0; any
// other argument is refused with exit 2.
func rejectArguments(args []string, stdout, stderr io.Writer) int {
	if len(args) == 1 && (args[0] == "-h" || args[0] == "--help") {
		fmt.Fprintln(stdout, usageLine)
		return 0
	}
	fmt.Fprintln(stderr, usageLine)
	fmt.Fprintln(stderr, "nas-alertmanager-ntfy-config: takes no arguments")
	return 2
}

func main() {
	if len(os.Args) > 1 {
		os.Exit(rejectArguments(os.Args[1:], os.Stdout, os.Stderr))
	}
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

// privateMode reports whether a file mode grants nothing to group or other.
func privateMode(mode uint32) bool { return mode&0o077 == 0 }

// readPrivate opens path with openPrivate and reads the same
// descriptor it checked: a regular file with no group or other permission.
func readPrivate(path, label string) (res secret.Secret, err error) {
	fd, err := openPrivate(path)
	if err != nil {
		return secret.Secret{}, fmt.Errorf("unable to open %s without following symlinks: %w", label, err)
	}
	file := os.NewFile(uintptr(fd), path) // #nosec G115 -- open succeeded
	defer file.Close()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return secret.Secret{}, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return secret.Secret{}, fmt.Errorf("%s must be a regular file", label)
	}
	if !privateMode(st.Mode) {
		return secret.Secret{}, fmt.Errorf("%s must not be accessible by group or other users", label)
	}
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

// trustedOwner is the uid that must own the directory holding each input.
var trustedOwner = 0

// openPrivate opens the final component with O_NOFOLLOW inside a directory
// that only trustedOwner can modify. The activated tree may reach that
// directory through root-owned symlinks; a less-privileged account cannot
// replace an entry in it.
func openPrivate(path string) (int, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return -1, unix.EINVAL
	}
	dir, err := unix.Open(filepath.Dir(path), unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	defer unix.Close(dir)
	var st unix.Stat_t
	if err := unix.Fstat(dir, &st); err != nil {
		return -1, err
	}
	if int(st.Uid) != trustedOwner || st.Mode&0o022 != 0 {
		return -1, errUntrustedDirectory
	}
	return unix.Openat(dir, filepath.Base(path), unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
}

var errUntrustedDirectory = errors.New("its directory is writable by an account other than root")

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
	if err := os.Chmod(dir, 0o700); err != nil { // #nosec G302 -- a directory needs search permission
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
	d, err := root.Open(".")
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
