package osupdate

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// copySettings stores the settings that an update may change in one archive.
func (t *transaction) copySettings(archive string) error {
	var present []string
	for _, path := range t.settings {
		if _, err := os.Lstat(path); err == nil {
			present = append(present, strings.TrimPrefix(path, "/"))
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if len(present) == 0 {
		return errors.New("The NAS has no settings to copy.")
	}
	// The archive holds passwords of networks, so it is private from the start.
	file, err := os.OpenFile(archive, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600) // #nosec G304 -- the update names it
	if err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return t.quiet("tar", append([]string{"--create", "--gzip", "--numeric-owner", "--file", archive, "--directory", "/", "--"}, present...)...)
}

// restoreSettings puts the copied settings back in place of the present ones. A
// setting that did not exist at the time of the copy goes.
func (t *transaction) restoreSettings() error {
	// Nothing may be removed for an archive that cannot be read to its end.
	if err := t.quiet("tar", "--list", "--gzip", "--file", t.snapshot); err != nil {
		return err
	}
	// Services own some of these directories. While they run, root must not write there.
	if err := t.updater.run("systemctl", "stop", protectedTarget); err != nil {
		return err
	}
	for _, path := range t.settings {
		if err := os.RemoveAll(path); err != nil {
			return fmt.Errorf("%w; the settings are in %s", err, t.snapshot)
		}
	}
	if err := t.updater.run("tar", "--extract", "--gzip", "--numeric-owner", "--same-owner", "--same-permissions",
		"--file", t.snapshot, "--directory", "/"); err != nil {
		return fmt.Errorf("%w; the settings are in %s", err, t.snapshot)
	}
	for _, path := range t.settings {
		if filepath.Base(path) == "system-connections" {
			return t.updater.run("nmcli", "connection", "reload")
		}
	}
	return nil
}
