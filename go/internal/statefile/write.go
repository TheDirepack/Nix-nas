// Package statefile reads and replaces the files that hold the state of the
// control plane. A replaced file is complete and durable, or unchanged. When
// only the sync of the directory failed, the change is in effect and the error
// is an outcome.Error.
package statefile

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"

	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
	"github.com/TheDirepack/Nix-nas/go/internal/outcome"
)

// Replaced by tests to fail after the change.
var syncDirectory = nascommon.FsyncDirectory

func Remove(path string) error {
	err := os.Remove(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return outcome.Committed("the removal of "+path, syncDirectory(filepath.Dir(path)))
}

func WriteJSON(path string, value any, mode os.FileMode) error {
	return Publish(path, mode, func(writer io.Writer) error {
		encoder := json.NewEncoder(writer)
		encoder.SetIndent("", "  ")
		return encoder.Encode(value)
	})
}

// Publish replaces a file that other users may read.
func Publish(path string, mode os.FileMode, write func(io.Writer) error) error {
	return replace(path, 0o755, mode, write)
}

func WritePrivate(path string, raw []byte) error {
	return Write(path, raw, 0o600)
}

func Write(path string, raw []byte, mode os.FileMode) error {
	return replace(path, 0o700, mode, func(file io.Writer) error {
		_, err := file.Write(raw)
		return err
	})
}

// replace writes a file next to path, syncs it and renames it into place.
// directory is the mode of a parent that does not exist yet.
func replace(path string, directory, mode os.FileMode, write func(io.Writer) error) error {
	parent := filepath.Dir(path)
	if err := os.MkdirAll(parent, directory); err != nil {
		return err
	}
	file, err := os.CreateTemp(parent, ".nas-v2-")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	err = write(file)
	if err := errors.Join(err, file.Chmod(mode), file.Sync(), file.Close()); err != nil {
		return err
	}
	if err := os.Rename(file.Name(), path); err != nil {
		return err
	}
	return outcome.Committed(path, syncDirectory(parent))
}
