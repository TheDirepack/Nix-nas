package appbackup

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// digestPath hashes the names, modes and contents of a file or a directory tree. It
// follows no link and refuses everything that is neither a file nor a directory.
func digestPath(path string) (string, error) {
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return "", err
	}
	defer root.Close()
	base := filepath.Base(path)
	digest := sha256.New()
	err = fs.WalkDir(root.FS(), base, func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		relative, err := filepath.Rel(base, name)
		if err != nil {
			return err
		}
		if info.IsDir() {
			fmt.Fprintf(digest, "d\x00%s\x00%o\x00", relative, info.Mode().Perm())
			return nil
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("%s is neither a file nor a directory", name)
		}
		fmt.Fprintf(digest, "f\x00%s\x00%o\x00%d\x00", relative, info.Mode().Perm(), info.Size())
		file, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if err != nil {
			return err
		}
		_, err = io.Copy(digest, file)
		return errors.Join(err, file.Close())
	})
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(digest.Sum(nil)), nil
}
