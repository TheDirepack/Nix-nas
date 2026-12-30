// +gobra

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

	"github.com/TheDirepack/Nix-nas/go/internal/outcome"
)

// Payload is the complete stdin a child process receives. It can only be
// fed into a StdinPipe, never into argv or the environment.
type Payload struct{ s Secret }

/*@
ghost
decreases
pure func (p Payload) Inner() Secret { return p.s }
@*/

// @ ensures res == p.Inner()
// @ decreases
// @ pure
func (p Payload) secret() (res Secret) { return p.s }

/*@
ghost
requires forall i int :: { hs[i] } 0 <= i && i < len(hs) && hs[i] != nil ==> hs[i].Inner() elem all
requires forall s Secret :: { s elem all } s elem all ==> acc(s.Mem(), _)
decreases len(hs)
pure func linesView(hs seq[Holder], all seq[Secret]) seq[byte] {
	return len(hs) == 0 ? seq[byte]{} :
		(hs[len(hs)-1] == nil ? linesView(hs[:len(hs)-1], all) :
			linesView(hs[:len(hs)-1], all) ++ hs[len(hs)-1].Inner().View() ++ seq[byte]{ '\n' })
}
@*/

// Lines renders each holder followed by a newline, the keepassxc-cli and
// nas-secrets stdin convention.
//
// @ requires forall i int :: { &hs[i] } 0 <= i && i < len(hs) ==> acc(&hs[i], 1/2) && hs[i] != nil
// @ requires forall s Secret :: { s elem HolderSecrets(seq(hs)) } s elem HolderSecrets(seq(hs)) ==> acc(s.Mem(), 1/16)
// @ ensures forall i int :: { &hs[i] } 0 <= i && i < len(hs) ==> acc(&hs[i], 1/2) && hs[i] != nil
// @ ensures forall s Secret :: { s elem HolderSecrets(seq(hs)) } s elem HolderSecrets(seq(hs)) ==> acc(s.Mem(), 1/16)
// @ ensures forall i int :: { hs[i] } 0 <= i && i < len(hs) ==> hs[i].Inner() elem HolderSecrets(seq(hs))
// @ ensures res.Inner().Mem() && res.Inner().View() == linesView(seq(hs), HolderSecrets(seq(hs)))
// @ decreases
func Lines(hs ...Holder) (res Payload) {
	// @ HolderSecretsCover(seq(hs))
	// @ ghost all := HolderSecrets(seq(hs))
	var out []byte
	// @ invariant 0 <= i && i <= len(hs)
	// @ invariant forall j int :: { &hs[j] } 0 <= j && j < len(hs) ==> acc(&hs[j], 1/2) && hs[j] != nil
	// @ invariant all == HolderSecrets(seq(hs))
	// @ invariant forall j int :: { hs[j] } 0 <= j && j < len(hs) ==> hs[j].Inner() elem all
	// @ invariant forall s Secret :: { s elem all } s elem all ==> acc(s.Mem(), 1/16)
	// @ invariant forall j int :: { &out[j] } 0 <= j && j < len(out) ==> acc(&out[j])
	// @ invariant seq(out) == linesView(seq(hs)[:i], all)
	// @ decreases len(hs) - i
	for i := 0; i < len(hs); i++ {
		h := hs[i]
		// @ ghost prev := seq(out)
		// @ assert h === hs[i] && h.Inner() elem all
		// @ assert acc(h.Inner().Mem(), 1/16)
		// @ assert h.secret() == h.Inner()
		out = h.secret().appendRaw(out)
		out = append( /*@ perm(1/2), @*/ grow(out, 1), '\n')
		// @ ghost nxt := seq(hs)[:i+1]
		// @ assert len(nxt) == i+1 && nxt[i] === h && nxt[:i] == seq(hs)[:i]
		// @ assert linesView(nxt, all) == prev ++ h.Inner().View() ++ seq[byte]{ '\n' }
	}
	// @ assert seq(hs)[:len(hs)] == seq(hs)
	return Payload{s: FromBytes(out)}
}

// Exact renders a secret file payload without a trailing newline.
//
// @ requires h != nil && acc(h.Inner().Mem(), 1/16)
// @ ensures acc(h.Inner().Mem(), 1/16)
// @ ensures res.Inner().Mem() && res.Inner().View() == h.Inner().View()
// @ decreases
func Exact(h Holder) (res Payload) {
	return Payload{s: FromBytes(h.secret().appendRaw(nil))}
}

// Destroy zeroises the rendered payload.
//
// @ requires p.Inner().Mem()
// @ ensures p.Inner().Mem() && p.Inner().View() == seq[byte]{}
// @ decreases
func (p Payload) Destroy() { p.s.Destroy() }

// StdinPipe is the write end of an OS pipe whose read end becomes a child's
// stdin. It is the only io.Writer secrets are ever written to.
type StdinPipe struct{ w *os.File }

// NewStdinPipe returns the secret write end and the read end for the child.
//
// @ ensures err == nil ==> res != nil && acc(&res.w)
// @ decreases
func NewStdinPipe() (res *StdinPipe, rd *os.File, err error) {
	r, w, err := os.Pipe()
	if err != nil {
		return nil, nil, fmt.Errorf("secret: stdin pipe: %w", err)
	}
	return &StdinPipe{w: w}, r, nil
}

// Close closes the write end without sending anything.
//
// @ requires acc(&p.w, 1/2)
// @ decreases
func (p *StdinPipe) Close() error {
	return p.w.Close()
}

// Feed writes the payload and closes the pipe. A child that exits before
// reading everything yields EPIPE, which is reported but not fatal to the
// caller's interpretation of the child's own exit status.
//
// @ requires dst != nil && acc(&dst.w, 1/2) && acc(p.Inner().Mem(), 1/16)
// @ ensures acc(p.Inner().Mem(), 1/16)
// @ decreases
func (p Payload) Feed(dst *StdinPipe) error {
	_, werr := dst.w.Write(p.s.bytes())
	cerr := dst.w.Close()
	return errors.Join(werr, cerr)
}

// WriteNewPrivateFile creates name inside root with mode 0600, refusing an
// existing file or a symlink, and writes the secret. os.Root confines the
// path to the staging directory.
//
// @ requires h != nil && acc(h.Inner().Mem(), 1/16)
// @ ensures acc(h.Inner().Mem(), 1/16)
// @ decreases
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
// contract is to print one (show-storage-key, show-ntfy-password,
// show-authentik-bootstrap). It accepts no writer so it cannot be pointed at
// a log, buffer or file.
//
// @ requires h != nil && acc(h.Inner().Mem(), 1/16)
// @ ensures acc(h.Inner().Mem(), 1/16)
// @ decreases
func DiscloseToStdout(prefix Lit, h Holder, suffix Lit) error {
	var out []byte
	out = prefix.appendTo(out)
	out = h.secret().appendRaw(out)
	out = suffix.appendTo(out)
	// @ assert seq(out) == strSeq(string(prefix)) ++ h.Inner().View() ++ strSeq(string(suffix))
	_, err := os.Stdout.Write(out)
	zero(out)
	// @ assert forall i int :: { out[i] } 0 <= i && i < len(out) ==> out[i] == 0
	return err
}

// InstallPrivateFile keeps descriptor ownership and secret bytes inside this
// sink. Replacement publishes a complete owner-read-only file atomically. An
// outcome.Error means that the file is in place.
//
// @ decreases
func InstallPrivateFile(src *os.Root, from string, dst *os.Root, to string, uid, gid int, replace bool) error {
	var reader io.Reader
	if src != nil {
		if !filepath.IsLocal(from) || filepath.Base(from) == "." {
			return errors.New("secret input must be relative to its root")
		}
		// @ assert len(from) > 0 && from[0] != '/'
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
		// @ assert unix.OpenFlags(fd) == unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC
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

// ReplacePrivateFile writes a secret straight to the owner-read-only file that
// atomically replaces name. An outcome.Error means that the file is in place.
//
// @ requires h != nil && acc(h.Inner().Mem(), 1/16)
// @ ensures acc(h.Inner().Mem(), 1/16)
// @ decreases
func ReplacePrivateFile(dst *os.Root, name string, h Holder, uid, gid int) error {
	return installPrivateReader(bytes.NewReader(h.secret().bytes()), dst, name, uid, gid, true)
}

// @ requires complete != nil && acc(complete, 1/2)
// @ preserves acc(result)
// @ decreases
func removeIncomplete(dst *os.Root, name string, complete *bool, result *error) {
	if !*complete {
		removePrivateInto(dst, name, result)
	}
}

// settlePublished marks what failed after the key replaced the destination.
//
// @ requires published != nil && acc(published, 1/2)
// @ preserves acc(result)
// @ decreases
func settlePublished(name string, published *bool, result *error) {
	if *published {
		*result = outcome.Committed(name, *result)
	}
}

// @ preserves acc(result)
// @ decreases
func removePrivateInto(root *os.Root, name string, result *error) {
	if err := root.Remove(name); err != nil && !errors.Is(err, os.ErrNotExist) {
		*result = errors.Join(*result, fmt.Errorf("remove private staging entry %q: %w", name, err))
	}
}

// installPrivateReader returns an outcome.Error when the file is in place and
// only the sync of its directory failed.
//
// @ decreases
func installPrivateReader(reader io.Reader, dst *os.Root, to string, uid, gid int, replace bool) (result error) {
	// @ share result
	name := to
	if replace {
		name = ".secret-" + rand.Text()
	}
	out, err := dst.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	complete /*@@@*/ := false
	defer removeIncomplete(dst, name, &complete, &result)
	if reader != nil {
		_, err = io.Copy(out, reader)
	}
	if err == nil {
		err = out.Chown(uid, gid)
	}
	if err == nil {
		err = out.Chmod(0o400)
	}
	// The rename must not reach the disk before the content.
	if err == nil {
		err = out.Sync()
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
	return outcome.Committed(to, syncDirectory(dst, filepath.Dir(to)))
}

// syncDirectory puts the names of a directory on the disk.
//
// @ decreases
func syncDirectory(root *os.Root, name string) error {
	directory, err := root.Open(name)
	if err != nil {
		return err
	}
	return errors.Join(directory.Sync(), directory.Close())
}

// ReadStagedKey checks and reads the same staged file descriptor.
//
// @ ensures err == nil ==> res.Inner().Mem() && len(res.Inner().View()) == 64
// @ ensures err == nil ==> forall i int :: { res.Inner().View()[i] } 0 <= i && i < 64 ==> hexSpec(res.Inner().View()[i])
// @ decreases
func ReadStagedKey(path string) (res HexKey, err error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return HexKey{}, fmt.Errorf("open staged storage key: %w", err)
	}
	// @ assert unix.OpenFlags(fd) == unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC
	file := os.NewFile(uintptr(fd), path) // #nosec G115 -- open succeeded
	defer file.Close()
	var st /*@@@*/ unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return HexKey{}, err
	}
	if st.Mode != unix.S_IFREG|0o400 || st.Uid != 0 || st.Gid != 0 {
		return HexKey{}, errors.New("storage key must be a regular file with mode 0400 and owned by root:root")
	}
	// @ assert st.Mode == unix.S_IFREG|0o400 && st.Uid == 0 && st.Gid == 0
	return ReadHexKey(file)
}

// ReadHexKey accepts exactly the 64 bytes of a hex key.
//
// @ ensures err == nil ==> res.Inner().Mem() && len(res.Inner().View()) == 64
// @ ensures err == nil ==> forall i int :: { res.Inner().View()[i] } 0 <= i && i < 64 ==> hexSpec(res.Inner().View()[i])
// @ decreases
func ReadHexKey(reader io.Reader) (res HexKey, err error) {
	var buf /*@@@*/ [65]byte
	n, err := io.ReadFull(reader, buf[:])
	defer zero(buf[:])
	if n != 64 || !errors.Is(err, io.ErrUnexpectedEOF) {
		return HexKey{}, errors.New("invalid storage key length")
	}
	value := FromBytes(buf[:n])
	key, err := NewHexKey(value, 64, "storage key")
	if err != nil {
		value.Destroy()
	}
	return key, err
}

// PublishRecoveryKey stages a complete key before replacing the destination. An
// outcome.Error means that the new key is in place.
//
// @ requires acc(key.Inner().Mem(), 1/16)
// @ ensures acc(key.Inner().Mem(), 1/16)
// @ decreases
func PublishRecoveryKey(root *os.Root, name string, key HexKey, uid, gid int) (result error) {
	// @ share result
	if !filepath.IsLocal(name) || filepath.Base(name) != name || name == "." {
		return errors.New("recovery-key destination must be a filename")
	}
	staging := ".nas-storage-key-" + rand.Text()
	if err := root.Mkdir(staging, 0o700); err != nil {
		return err
	}
	published /*@@@*/ := false
	defer settlePublished(name, &published, &result)
	defer removePrivateInto(root, staging, &result)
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
	var stat /*@@@*/ unix.Stat_t
	if err := unix.Fstat(stagingFD, &stat); err != nil {
		return err
	}
	if stat.Mode&0o777 != 0o700 || int(stat.Uid) != uid {
		return errors.New("recovery-key staging directory has unsafe ownership or permissions")
	}
	// @ assert stat.Mode&0o777 == 0o700 && int(stat.Uid) == uid
	private, err := os.OpenRoot(fmt.Sprintf("/proc/self/fd/%d", stagingFD))
	if err != nil {
		return err
	}
	defer private.Close()
	defer removePrivateInto(private, "key", &result)
	if err := installPrivateReader(bytes.NewReader(key.s.bytes()), private, "key", uid, gid, false); err != nil {
		// Also a committed staging file is no published key.
		return fmt.Errorf("stage the recovery key: %w", err)
	}
	if err := unix.Renameat(stagingFD, "key", parentFD, name); err != nil {
		return err
	}
	published = true
	return parent.Sync()
}
