package stateio

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"syscall"

	"github.com/TheDirepack/Nix-nas/go/internal/staterule"
	// @ "github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

// Extraction writes bundle members below a staging directory. Every path is
// created exclusively through an os.Root, at most once, and Abort removes
// everything the extraction created.
type Extraction struct {
	root         *os.Root
	created      []string
	dirs         map[string]fs.FileMode
	seen         map[string]bool
	implicitMode fs.FileMode
}

// @ pred (e *Extraction) Mem() {
// @ 	acc(&e.root) && acc(&e.created) && acc(&e.dirs) && acc(&e.seen) && acc(&e.implicitMode) &&
// @ 	acc(e.dirs) && acc(e.seen) &&
// @ 	forall i int :: { &e.created[i] } 0 <= i && i < len(e.created) ==> acc(&e.created[i])
// @ }

// Seen reports whether a member named name was already written.
//
// @ ghost
// @ requires acc(e.Mem(), _)
// @ pure
// @ decreases
// @ func (e *Extraction) Seen(name string) bool { return unfolding acc(e.Mem(), _) in name elem domain(e.seen) }

// BeginExtraction opens destination, which must be an existing directory.
//
// @ ensures err == nil ==> res.Mem()
func BeginExtraction(destination string) (res *Extraction, err error) {
	root, err := os.OpenRoot(destination)
	if err != nil {
		return nil, err
	}
	mask := syscall.Umask(0)
	syscall.Umask(mask)
	if mask < 0 || mask > 0o777 {
		return nil, errors.Join(fmt.Errorf("invalid file creation mask: %d", mask), root.Close())
	}
	res = &Extraction{
		root: root, dirs: make(map[string]fs.FileMode), seen: make(map[string]bool),
		implicitMode: 0o777 &^ fs.FileMode(mask),
	}
	// @ fold res.Mem()
	return res, nil
}

// Member writes one member: a directory (size 0) or a regular file of exactly
// size bytes read from data. The name must satisfy staterule.ValidMemberName
// and must not repeat an earlier member.
//
// @ requires e.Mem()
// @ ensures e.Mem()
// @ ensures err == nil ==> syspath.RelSpec(name) && len(name) <= staterule.MaxMemberNameBytes
// @ ensures err == nil ==> 0 <= size && (dir ==> size == 0) && !old(e.Seen(name))
func (e *Extraction) Member(name string, dir bool, mode fs.FileMode, size int64, data io.Reader) (err error) {
	if !staterule.ValidMemberName(name) || size < 0 || (dir && size != 0) {
		return errors.New("invalid state extraction member")
	}
	// @ unfold e.Mem()
	if _, found := e.seen[name]; found {
		// @ fold e.Mem()
		return fmt.Errorf("duplicate state extraction path: %s", name)
	}
	e.seen[name] = true
	// @ fold e.Mem()
	if dir {
		if err := e.directory(name); err != nil {
			return err
		}
		// @ unfold e.Mem()
		e.dirs[name] = mode.Perm()
		// @ fold e.Mem()
		return nil
	}
	if err := e.directory(path.Dir(name)); err != nil {
		return err
	}
	// @ unfold e.Mem()
	file, openErr := e.root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if openErr != nil {
		// @ fold e.Mem()
		return openErr
	}
	e.created = append( /*@ perm(1/2), @*/ e.created, name)
	// @ fold e.Mem()
	return finishFile(file, data, size, mode.Perm())
}

// directory creates name and its missing ancestors. Every ancestor below
// staging must have been created by this extraction.
//
// @ requires e.Mem()
// @ ensures e.Mem()
func (e *Extraction) directory(name string) error {
	if name == "." {
		return nil
	}
	// @ unfold e.Mem()
	if _, ok := e.dirs[name]; ok {
		// @ fold e.Mem()
		return nil
	}
	// @ fold e.Mem()
	if err := e.directory(path.Dir(name)); err != nil {
		return err
	}
	// @ unfold e.Mem()
	// @ defer fold e.Mem()
	if err := e.root.Mkdir(name, 0o700); err != nil {
		return err
	}
	e.dirs[name] = e.implicitMode
	e.created = append( /*@ perm(1/2), @*/ e.created, name)
	return nil
}

// Commit applies the recorded directory modes, deepest first, and closes the
// root. On failure everything created is removed.
//
// @ requires e.Mem()
func (e *Extraction) Commit() (err error) {
	// @ unfold e.Mem()
	// @ invariant acc(&e.root) && acc(&e.created) && acc(&e.dirs) && acc(e.dirs) && -1 <= i && i < len(e.created)
	// @ invariant forall j int :: { &e.created[j] } 0 <= j && j < len(e.created) ==> acc(&e.created[j])
	for i := len(e.created) - 1; i >= 0; i-- {
		name := e.created[i]
		if mode, ok := e.dirs[name]; ok {
			if err = e.root.Chmod(name, mode); err != nil {
				break
			}
		}
	}
	if err != nil {
		// @ fold e.Mem()
		e.Abort()
		return err
	}
	return e.root.Close()
}

// Abort removes everything the extraction created, newest first, and closes
// the root.
//
// @ requires e.Mem()
func (e *Extraction) Abort() {
	// @ unfold e.Mem()
	// @ invariant acc(&e.root) && acc(&e.created) && -1 <= i && i < len(e.created)
	// @ invariant forall j int :: { &e.created[j] } 0 <= j && j < len(e.created) ==> acc(&e.created[j])
	for i := len(e.created) - 1; i >= 0; i-- {
		_ = e.root.Remove(e.created[i])
	}
	_ = e.root.Close()
}

// @ requires file != nil && 0 <= size
func finishFile(file *os.File, input io.Reader, size int64, mode fs.FileMode) (err error) {
	// @ share err
	defer closeInto(&err, file)
	if _, err := io.CopyN(file, input, size); err != nil {
		return err
	}
	if err := file.Chmod(mode); err != nil {
		return err
	}
	return file.Sync()
}

type frame struct {
	Name string
	Dir  bool
	Mode fs.FileMode
	Size int64
}

// decodeFrame promises nothing about the fields: Member validates them all.
//
// @ trusted
func decodeFrame(line []byte) (res frame, err error) {
	err = json.Unmarshal(line, &res)
	return res, err
}

// extractFrames reads the framed member stream of the Python coordinator: a
// JSON header line per member followed by its bytes, ended by "null". It is
// removed together with that coordinator.
func extractFrames(destination string, input io.Reader) (err error) {
	extraction, err := BeginExtraction(destination)
	if err != nil {
		return err
	}
	reader := bufio.NewReaderSize(input, 32*1024)
	// @ invariant extraction.Mem()
	for {
		line, err := reader.ReadSlice('\n')
		if err != nil {
			extraction.Abort()
			return fmt.Errorf("incomplete state extraction stream: %w", err)
		}
		if string(line) == "null\n" {
			return extraction.Commit()
		}
		m, err := decodeFrame(line)
		if err != nil {
			extraction.Abort()
			return err
		}
		if err := extraction.Member(m.Name, m.Dir, m.Mode, m.Size, reader); err != nil {
			extraction.Abort()
			return fmt.Errorf("unable to extract state member %s: %w", m.Name, err)
		}
	}
}
