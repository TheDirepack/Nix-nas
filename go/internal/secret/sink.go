package secret

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// Payload is the complete stdin a child process receives. It can only be
// fed into a StdinPipe, never into argv or the environment.
type Payload struct{ s Secret }

// Lines renders each holder followed by a newline, the keepassxc-cli and
// nas-secrets stdin convention.
func Lines(hs ...Holder) Payload {
	var out []byte
	for _, h := range hs {
		out = h.secret().appendRaw(out)
		out = append(out, '\n')
	}
	return Payload{s: FromBytes(out)}
}

// Exact renders a secret file payload without a trailing newline.
func Exact(h Holder) Payload {
	return Payload{s: FromBytes(h.secret().appendRaw(nil))}
}

// Destroy zeroises the rendered payload.
func (p Payload) Destroy() { p.s.Destroy() }

func (p Payload) secret() Secret { return p.s }

// StdinPipe is the write end of an OS pipe whose read end becomes a child's
// stdin. It is the only io.Writer secrets are ever written to.
type StdinPipe struct{ w *os.File }

// NewStdinPipe returns the secret write end and the read end for the child.
func NewStdinPipe() (*StdinPipe, *os.File, error) {
	r, w, err := os.Pipe()
	if err != nil {
		return nil, nil, fmt.Errorf("secret: stdin pipe: %w", err)
	}
	return &StdinPipe{w: w}, r, nil
}

// Close closes the write end without sending anything.
func (p *StdinPipe) Close() error { return p.w.Close() }

// Feed writes the payload and closes the pipe. A child that exits before
// reading everything yields EPIPE, which is reported but not fatal to the
// caller's interpretation of the child's own exit status.
func (p Payload) Feed(dst *StdinPipe) error {
	_, werr := dst.w.Write(p.s.bytes())
	cerr := dst.w.Close()
	return errors.Join(werr, cerr)
}

// WriteNewPrivateFile creates name inside root with mode 0600, refusing an
// existing file or a symlink, and writes the secret. os.Root confines the
// path to the staging directory.
func WriteNewPrivateFile(root *os.Root, name string, h Holder) error {
	f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("secret: create %s: %w", name, err)
	}
	_, werr := f.Write(h.secret().bytes())
	cerr := f.Close()
	return errors.Join(werr, cerr)
}

// DiscloseToStdout prints a secret for the commands whose documented
// contract is to print one (show-zfs-key, show-ntfy-password,
// show-authentik-bootstrap). It accepts no writer so it cannot be pointed at
// a log, buffer or file.
func DiscloseToStdout(prefix Lit, h Holder, suffix Lit) error {
	var out []byte
	out = prefix.appendTo(out)
	out = h.secret().appendRaw(out)
	out = suffix.appendTo(out)
	_, err := os.Stdout.Write(out)
	clear(out)
	return err
}

// InstallPrivateFile keeps descriptor ownership and secret bytes inside this
// sink. Replacement publishes a complete owner-read-only file atomically.
func InstallPrivateFile(src *os.Root, from string, dst *os.Root, to string, uid, gid int, replace bool) error {
	var reader io.Reader
	if src != nil {
		if !filepath.IsLocal(from) || filepath.Base(from) == "." {
			return errors.New("secret input must be relative to its root")
		}
		parent, err := src.Open(filepath.Dir(from))
		if err != nil {
			return err
		}
		defer parent.Close()
		// os.Root follows in-root symlinks. Open the final component relative to
		// its pinned parent to enforce O_NOFOLLOW at the actual read boundary.
		fd, err := unix.Openat(int(parent.Fd()), filepath.Base(from), unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0) // #nosec G115 -- OS descriptor fits int
		if err != nil {
			return err
		}
		input := os.NewFile(uintptr(fd), from) // #nosec G115 -- openat succeeded
		defer input.Close()
		st, err := input.Stat()
		if err != nil {
			return err
		}
		if !st.Mode().IsRegular() {
			return errors.New("secret input must be a regular file")
		}
		reader = input
	}
	return installPrivateReader(reader, dst, to, uid, gid, replace)
}

func installPrivateReader(reader io.Reader, dst *os.Root, to string, uid, gid int, replace bool) error {
	name := to
	if replace {
		name = ".secret-" + rand.Text()
	}
	out, err := dst.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	complete := false
	defer func() {
		if !complete {
			_ = dst.Remove(name)
		}
	}()
	if reader != nil {
		_, err = io.Copy(out, reader)
	}
	if err == nil {
		err = out.Chown(uid, gid)
	}
	if err == nil {
		err = out.Chmod(0o400)
	}
	if err := errors.Join(err, out.Close()); err != nil {
		return err
	}
	if replace {
		if err := dst.Rename(name, to); err != nil {
			return err
		}
	}
	complete = true
	return nil
}

// ReadStagedZFSKey checks and reads the same staged file descriptor.
func ReadStagedZFSKey(path string) (HexKey, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return HexKey{}, fmt.Errorf("open staged ZFS key: %w", err)
	}
	file := os.NewFile(uintptr(fd), path) // #nosec G115 -- open succeeded
	defer file.Close()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return HexKey{}, err
	}
	if st.Mode != unix.S_IFREG|0o400 || st.Uid != 0 || st.Gid != 0 {
		return HexKey{}, errors.New("ZFS key must be a regular file with mode 0400 and owned by root:root")
	}
	return ReadHexZFSKey(file)
}

// ReadHexZFSKey accepts exactly the 64 bytes of a ZFS hex key.
func ReadHexZFSKey(reader io.Reader) (HexKey, error) {
	var buf [65]byte
	n, err := io.ReadFull(reader, buf[:])
	defer clear(buf[:])
	if n != 64 || !errors.Is(err, io.ErrUnexpectedEOF) {
		return HexKey{}, errors.New("invalid ZFS key length")
	}
	value := FromBytes(buf[:n])
	key, err := NewHexKey(value, 64, "ZFS key")
	if err != nil {
		value.Destroy()
	}
	return key, err
}

// PublishRecoveryKey stages a complete key before replacing the destination.
func PublishRecoveryKey(root *os.Root, name string, key HexKey, uid, gid int) error {
	if !filepath.IsLocal(name) || filepath.Base(name) != name || name == "." {
		return errors.New("recovery-key destination must be a filename")
	}
	staging := ".nas-zfs-key-" + rand.Text()
	if err := root.Mkdir(staging, 0o700); err != nil {
		return err
	}
	defer root.Remove(staging)
	parent, err := root.Open(".")
	if err != nil {
		return err
	}
	defer parent.Close()

	// An output directory can be writable by the operator. Verify the pinned
	// staging directory before writing and rename relative to its descriptor.
	parentFD := int(parent.Fd()) // #nosec G115 -- descriptor fits int
	stagingFD, err := unix.Openat(parentFD, staging, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(stagingFD)
	var stat unix.Stat_t
	if err := unix.Fstat(stagingFD, &stat); err != nil {
		return err
	}
	if stat.Mode&0o777 != 0o700 || int(stat.Uid) != uid {
		return errors.New("recovery-key staging directory has unsafe ownership or permissions")
	}
	private, err := os.OpenRoot(fmt.Sprintf("/proc/self/fd/%d", stagingFD))
	if err != nil {
		return err
	}
	defer private.Close()
	if err := installPrivateReader(bytes.NewReader(key.s.bytes()), private, "key", uid, gid, false); err != nil {
		return err
	}
	defer private.Remove("key")
	return unix.Renameat(stagingFD, "key", parentFD, name)
}
