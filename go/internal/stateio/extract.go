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
	"strings"
	"syscall"
	"unicode/utf8"
)

type member struct {
	Name string
	Dir  bool
	Mode fs.FileMode
	Size int64
}

// @ ensures res ==> name != "." && len(name) <= 4096 && fs.ValidPath(name)
// @ ensures res ==> forall i int :: { name[i] } 0 <= i && i < len(name) ==> name[i] >= 32 && name[i] != 127
// @ ensures res ==> forall i int :: { strings.SplitSpec(name, "/")[i] } 0 <= i && i < len(strings.SplitSpec(name, "/")) ==> len(strings.SplitSpec(name, "/")[i]) <= 255
func validMemberName(name string) (res bool) {
	if name == "." || !fs.ValidPath(name) || !utf8.ValidString(name) || len(name) > 4096 {
		return false
	}
	components := strings.Split(name, "/")
	// @ invariant forall j int :: { &components[j] } 0 <= j && j < len(components) ==> acc(&components[j])
	// @ invariant len(components) == len(strings.SplitSpec(name, "/"))
	// @ invariant forall j int :: { &components[j] } 0 <= j && j < len(components) ==> components[j] == strings.SplitSpec(name, "/")[j]
	// @ invariant forall j int :: { strings.SplitSpec(name, "/")[j] } 0 <= j && j < pi ==> len(strings.SplitSpec(name, "/")[j]) <= 255
	for _, component := range components /*@ with pi @*/ {
		if len(component) > 255 {
			return false
		}
	}
	// @ invariant 0 <= i && i <= len(name)
	// @ invariant forall j int :: { name[j] } 0 <= j && j < i ==> name[j] >= 32 && name[j] != 127
	for i := 0; i < len(name); i++ {
		if c := name[i]; c < 32 || c == 127 {
			return false
		}
	}
	return true
}

type extraction struct {
	root         *os.Root
	created      []string
	dirs         map[string]fs.FileMode
	implicitMode fs.FileMode
}

// @ pred (e *extraction) Mem() {
// @ 	acc(&e.root, _) && acc(&e.created) && acc(&e.dirs, _) && acc(&e.implicitMode, _) && acc(e.dirs) &&
// @ 	forall i int :: { &e.created[i] } 0 <= i && i < len(e.created) ==> acc(&e.created[i])
// @ }

// @ preserves e.Mem()
func (e *extraction) directory(name string) error {
	// @ unfold e.Mem()
	// @ defer fold e.Mem()
	if name == "." {
		return nil
	}
	var chain []string
	// @ invariant acc(&e.root, _) && acc(&e.created) && acc(&e.dirs, _) && acc(&e.implicitMode, _) && acc(e.dirs) && acc(chain)
	// @ invariant forall j int :: { &e.created[j] } 0 <= j && j < len(e.created) ==> acc(&e.created[j])
	// @ invariant forall j int :: { &chain[j] } 0 <= j && j < len(chain) ==> acc(&chain[j])
	for n := name; n != "." && n != "/"; n = path.Dir(n) {
		if _, ok := e.dirs[n]; ok {
			break
		}
		chain = append( /*@ perm(1/2), @*/ chain, n)
	}
	// @ invariant acc(&e.root, _) && acc(&e.created) && acc(&e.dirs, _) && acc(&e.implicitMode, _) && acc(e.dirs) && acc(chain) && -1 <= i && i < len(chain)
	// @ invariant forall j int :: { &e.created[j] } 0 <= j && j < len(e.created) ==> acc(&e.created[j])
	// @ invariant forall j int :: { &chain[j] } 0 <= j && j < len(chain) ==> acc(&chain[j])
	for i := len(chain) - 1; i >= 0; i-- {
		// Every ancestor below staging must have been created by this extraction.
		if err := e.root.Mkdir(chain[i], 0o700); err != nil {
			return err
		}
		e.dirs[chain[i]] = e.implicitMode
		e.created = append( /*@ perm(1/2), @*/ e.created, chain[i])
	}
	return nil
}

// @ preserves e.Mem()
func (e *extraction) write(m member, input io.Reader) error {
	if m.Dir {
		if err := e.directory(m.Name); err != nil {
			return err
		}
		// @ unfold e.Mem()
		e.dirs[m.Name] = m.Mode.Perm()
		// @ fold e.Mem()
		return nil
	}
	if err := e.directory(path.Dir(m.Name)); err != nil {
		return err
	}
	// @ unfold e.Mem()
	file, err := e.root.OpenFile(m.Name, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		// @ fold e.Mem()
		return err
	}
	// @ assert file != nil
	e.created = append( /*@ perm(1/2), @*/ e.created, m.Name)
	// @ fold e.Mem()
	return finishFile(file, input, m.Size, m.Mode.Perm())
}

func extract(destination string, input io.Reader) (err error) {
	// @ share err
	root, err := os.OpenRoot(destination)
	if err != nil {
		return err
	}
	defer root.Close()
	mask := syscall.Umask(0)
	syscall.Umask(mask)
	if mask < 0 || mask > 0o777 {
		return fmt.Errorf("invalid file creation mask: %d", mask)
	}
	e /*@@@*/ := extraction{root: root, dirs: make(map[string]fs.FileMode), implicitMode: 0o777 &^ fs.FileMode(mask)}
	// @ fold e.Mem()
	defer removeCreated(&err, root, &e)

	reader := bufio.NewReaderSize(input, 32*1024)
	seen := make(map[string]bool)
	// @ invariant acc(&err) && (&e).Mem() && acc(seen)
	for {
		// The caller validates raw tar/PAX headers and limits before forwarding members.
		line, err := reader.ReadSlice('\n')
		if err != nil {
			return fmt.Errorf("incomplete state extraction stream: %w", err)
		}
		if string(line) == "null\n" {
			break
		}
		var m /*@@@*/ member
		if err := json.Unmarshal(line, &m); err != nil {
			return err
		}
		if !validMemberName(m.Name) || m.Size < 0 || (m.Dir && m.Size != 0) {
			return errors.New("invalid state extraction member")
		}
		if seen[m.Name] {
			return fmt.Errorf("duplicate state extraction path: %s", m.Name)
		}
		// @ assert m.Size >= 0 && (m.Dir ==> m.Size == 0) && !seen[m.Name]
		seen[m.Name] = true
		if err := e.write(m, reader); err != nil {
			return fmt.Errorf("unable to extract state member %s: %w", m.Name, err)
		}
	}
	// @ unfold e.Mem()
	// @ invariant acc(&err) && acc(&e.root, _) && acc(&e.implicitMode, _) && acc(&e.created) && acc(&e.dirs, _) && acc(e.dirs) && -1 <= i && i < len(e.created)
	// @ invariant forall j int :: { &e.created[j] } 0 <= j && j < len(e.created) ==> acc(&e.created[j])
	for i := len(e.created) - 1; i >= 0; i-- {
		name := e.created[i]
		if mode, ok := e.dirs[name]; ok {
			if err := root.Chmod(name, mode); err != nil {
				// @ fold e.Mem()
				return err
			}
		}
	}
	// @ fold e.Mem()
	return nil
}

// removeCreated undoes a failed extraction in reverse creation order.
// @ requires acc(err) && (*err != nil ==> e.Mem())
// @ ensures acc(err)
func removeCreated(err *error, root *os.Root, e *extraction) {
	if *err != nil {
		// @ unfold e.Mem()
		// @ invariant acc(&e.created) && -1 <= i && i < len(e.created)
		// @ invariant forall j int :: { &e.created[j] } 0 <= j && j < len(e.created) ==> acc(&e.created[j])
		for i := len(e.created) - 1; i >= 0; i-- {
			_ = root.Remove(e.created[i])
		}
	}
}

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
