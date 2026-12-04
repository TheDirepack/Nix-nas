package nascommon

import (
	"os"
	"syscall"
)

// FsyncDirectory persists a directory-entry mutation without imposing caller
// policy.
func FsyncDirectory(path string) error {
	dir, err := os.OpenFile(path, os.O_RDONLY|syscall.O_DIRECTORY, 0) // #nosec G304 -- caller supplies the parent of its authority file
	if err != nil {
		return err
	}
	syncErr := dir.Sync()
	closeErr := dir.Close()
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}
