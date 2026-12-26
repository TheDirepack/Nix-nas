package nasstate

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"

	"github.com/TheDirepack/Nix-nas/go/internal/audit"
)

func openNoFollow(path string) (*os.File, error) {
	// #nosec G304 -- opens the operator-selected bundle without following a final symlink.
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
}

func fileContentDigest(path string) (string, error) {
	file, err := openNoFollow(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	sum := sha256.New()
	if _, err := io.Copy(sum, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(sum.Sum(nil)), nil
}

// dirContentDigest hashes names and content of a tree while ignoring modes
// and ownership, which restore deliberately preserves locally.
func dirContentDigest(root string) (string, error) {
	sum := sha256.New()
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if path == root {
			return nil
		}
		relative, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		relative = filepath.ToSlash(relative)
		switch {
		case entry.IsDir():
			sum.Write([]byte("d\x00" + relative + "\x00"))
		case entry.Type().IsRegular():
			sum.Write([]byte("f\x00" + relative + "\x00"))
			file, err := openNoFollow(path)
			if err != nil {
				return err
			}
			_, copyErr := io.Copy(sum, file)
			if err := errors.Join(copyErr, file.Close()); err != nil {
				return err
			}
		default:
			return stateErrorf("State authority contains an unsupported object: %s", path)
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(sum.Sum(nil)), nil
}

func contentDigests(live, payload string) (liveDigest, payloadDigest string, comparable bool, err error) {
	liveInfo, err := os.Lstat(live)
	if err != nil {
		return "", "", false, err
	}
	payloadInfo, err := os.Lstat(payload)
	if err != nil {
		return "", "", false, err
	}
	switch {
	case liveInfo.Mode().IsRegular() && payloadInfo.Mode().IsRegular():
		if liveDigest, err = fileContentDigest(live); err == nil {
			payloadDigest, err = fileContentDigest(payload)
		}
	case liveInfo.IsDir() && payloadInfo.IsDir():
		if liveDigest, err = dirContentDigest(live); err == nil {
			payloadDigest, err = dirContentDigest(payload)
		}
	default:
		return "", "", false, nil
	}
	return liveDigest, payloadDigest, err == nil, err
}

// restoredContentMatches compares content while ignoring local ownership and
// mode policy: restore preserves the destination's modes, so a mode-only
// difference counts neither as drift nor as a failed restore.
func restoredContentMatches(live, payload string) (bool, error) {
	liveDigest, payloadDigest, comparable, err := contentDigests(live, payload)
	if err != nil {
		var state *StateError
		if errors.As(err, &state) {
			return false, nil
		}
		return false, err
	}
	return comparable && liveDigest == payloadDigest, nil
}

// holdsPayload reports whether an append-only authority has everything that the
// bundle has. It may have more.
func holdsPayload(staging *Staging, entry Entry, authority Authority) (bool, error) {
	payload, err := payloadPath(staging, entry)
	if err != nil {
		return false, err
	}
	return audit.Holds(authority.Source(), payload)
}

// verifyRestoredState re-hashes each restored authority and compares it with
// the bundle payload; a failure triggers rollback before the journal commits.
func (m *Manager) verifyRestoredState(staging *Staging, manifest *Manifest) error {
	registry, err := m.registryByName()
	if err != nil {
		return err
	}
	for _, entry := range manifest.Entries {
		if entry.Status != StatusCaptured {
			continue
		}
		authority, err := registry.lookup(entry.Name)
		if err != nil {
			return err
		}
		exists, err := pathExists(authority.Source())
		if err != nil {
			return err
		}
		if !exists {
			return stateErrorf("Post-restore validation failed for %s: restored path is missing at %s", entry.Name, authority.Source())
		}
		if authority.AppendOnly() {
			if holds, err := holdsPayload(staging, entry, authority); err != nil {
				return err
			} else if !holds {
				return stateErrorf("Post-restore validation failed for %s: entries are missing", entry.Name)
			}
			continue
		}
		payload, err := payloadPath(staging, entry)
		if err != nil {
			return err
		}
		current, expected, comparable, err := contentDigests(authority.Source(), payload)
		if err != nil {
			return err
		}
		if !comparable {
			return stateErrorf("Post-restore validation failed for %s: restored kind mismatch", entry.Name)
		}
		if current != expected {
			return stateErrorf("Post-restore validation failed for %s: digest mismatch", entry.Name)
		}
	}
	return nil
}

// restoreDrift reports whether any authority differs from the bundle. A
// restore of identical state would otherwise capture a rollback, quiesce
// services for no change.
func (m *Manager) restoreDrift(staging *Staging, manifest *Manifest) (bool, error) {
	registry, err := m.registryByName()
	if err != nil {
		return false, err
	}
	for _, entry := range manifest.Entries {
		authority, err := registry.lookup(entry.Name)
		if err != nil {
			return false, err
		}
		switch {
		case entry.Status == StatusCaptured:
			exists, err := pathExists(authority.Source())
			if err != nil || !exists {
				return true, err
			}
			if authority.AppendOnly() {
				holds, err := holdsPayload(staging, entry, authority)
				if err != nil || !holds {
					return true, err
				}
				continue
			}
			payload, err := payloadPath(staging, entry)
			if err != nil {
				return false, err
			}
			// Restore keeps the destination's local ownership and mode policy,
			// so only content counts as drift.
			matches, err := m.fn.contentMatches(authority.Source(), payload)
			if err != nil || !matches {
				return true, err
			}
		case entry.Status == StatusAbsent && authority.Kind() == KindPath && !authority.AppendOnly():
			exists, err := pathExists(authority.Source())
			if err != nil || exists {
				return true, err
			}
		}
	}
	return false, nil
}
