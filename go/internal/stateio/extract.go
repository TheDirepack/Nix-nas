package main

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

func validMemberName(name string) bool {
	if name == "." || !fs.ValidPath(name) || !utf8.ValidString(name) || len(name) > 4096 {
		return false
	}
	for _, component := range strings.Split(name, "/") {
		if len(component) > 255 {
			return false
		}
	}
	for _, c := range name {
		if c < 32 || c == 127 {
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

func (e *extraction) directory(name string) error {
	if name == "." {
		return nil
	}
	if _, ok := e.dirs[name]; ok {
		return nil
	}
	if err := e.directory(path.Dir(name)); err != nil {
		return err
	}
	// Every ancestor below staging must have been created by this extraction.
	if err := e.root.Mkdir(name, 0o700); err != nil {
		return err
	}
	e.dirs[name] = e.implicitMode
	e.created = append(e.created, name)
	return nil
}

func (e *extraction) write(m member, input io.Reader) error {
	if m.Dir {
		if err := e.directory(m.Name); err != nil {
			return err
		}
		e.dirs[m.Name] = m.Mode.Perm()
		return nil
	}
	if err := e.directory(path.Dir(m.Name)); err != nil {
		return err
	}
	file, err := e.root.OpenFile(m.Name, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	e.created = append(e.created, m.Name)
	return finishFile(file, input, m.Size, m.Mode.Perm())
}

func extract(destination string, input io.Reader) (err error) {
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
	e := extraction{root: root, dirs: make(map[string]fs.FileMode), implicitMode: 0o777 &^ fs.FileMode(mask)}
	defer func() {
		if err != nil {
			for i := len(e.created) - 1; i >= 0; i-- {
				_ = root.Remove(e.created[i])
			}
		}
	}()

	reader := bufio.NewReaderSize(input, 32*1024)
	seen := make(map[string]bool)
	for {
		// Python validates raw tar/PAX headers and limits before forwarding members.
		line, err := reader.ReadSlice('\n')
		if err != nil {
			return fmt.Errorf("incomplete state extraction stream: %w", err)
		}
		if string(line) == "null\n" {
			break
		}
		var m member
		if err := json.Unmarshal(line, &m); err != nil {
			return err
		}
		if !validMemberName(m.Name) || m.Size < 0 || (m.Dir && m.Size != 0) {
			return errors.New("invalid state extraction member")
		}
		if seen[m.Name] {
			return fmt.Errorf("duplicate state extraction path: %s", m.Name)
		}
		seen[m.Name] = true
		if err := e.write(m, reader); err != nil {
			return fmt.Errorf("unable to extract state member %s: %w", m.Name, err)
		}
	}
	for i := len(e.created) - 1; i >= 0; i-- {
		name := e.created[i]
		if mode, ok := e.dirs[name]; ok {
			if err := root.Chmod(name, mode); err != nil {
				return err
			}
		}
	}
	return nil
}

func finishFile(file *os.File, input io.Reader, size int64, mode fs.FileMode) (err error) {
	defer func() { err = errors.Join(err, file.Close()) }()
	if _, err := io.CopyN(file, input, size); err != nil {
		return err
	}
	if err := file.Chmod(mode); err != nil {
		return err
	}
	return file.Sync()
}
