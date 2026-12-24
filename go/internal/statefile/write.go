// Package statefile reads and replaces the files that hold the state of the control plane. A replaced file is complete and durable, or unchanged.
package statefile

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"

	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
)

func Remove(path string) error {
	err := os.Remove(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return nascommon.FsyncDirectory(filepath.Dir(path))
}

func WriteJSON(path string, value any, mode os.FileMode) error {
	return Publish(path, mode, func(writer io.Writer) error {
		encoder := json.NewEncoder(writer)
		encoder.SetIndent("", "  ")
		return encoder.Encode(value)
	})
}

func Publish(path string, mode os.FileMode, write func(io.Writer) error) error {
	return publishFile(path, mode, func(file *os.File) error { return write(file) })
}

func publishFile(path string, mode os.FileMode, write func(*os.File) error) error {
	parent := filepath.Dir(path)
	if err := os.MkdirAll(parent, 0o755); err != nil { // #nosec G301 -- the runtime inventory is public
		return err
	}
	file, err := os.CreateTemp(parent, ".nas-v2-*.json")
	if err != nil {
		return err
	}
	defer file.Close()
	defer os.Remove(file.Name())
	err = write(file)
	if err != nil {
		return err
	}
	if err := file.Chmod(mode); err != nil { // #nosec G302 -- caller selects the output policy
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Rename(file.Name(), path); err != nil {
		return err
	}
	return nascommon.FsyncDirectory(parent)
}

func WritePrivate(path string, raw []byte) error {
	return Write(path, raw, 0o600)
}

func Write(path string, raw []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	file, err := os.CreateTemp(dir, ".nas-v2-reconciled-")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, writeErr := file.Write(raw)
	if err := errors.Join(writeErr, file.Chmod(mode), file.Sync(), file.Close()); err != nil {
		return err
	}
	if err := os.Rename(file.Name(), path); err != nil {
		return err
	}
	return nascommon.FsyncDirectory(dir)
}
