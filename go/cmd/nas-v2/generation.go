package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

func ensureRealDirectory(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("generation path is not a real directory: %s", path)
	}
	return nil
}

func replaceGenerationLink(path, target string, syncDirectory func(string) error) error {
	parent := filepath.Dir(path)
	staging, err := os.MkdirTemp(parent, ".nas-v2-link-")
	if err != nil {
		return err
	}
	defer os.Remove(staging)
	candidate := filepath.Join(staging, "link")
	if err := os.Symlink(target, candidate); err != nil {
		return err
	}
	defer os.Remove(candidate)
	info, err := os.Lstat(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	legacy := filepath.Join(staging, "previous")
	if info != nil && info.IsDir() {
		if err := os.Rename(path, legacy); err != nil {
			return err
		}
	} else if info != nil && info.Mode()&os.ModeSymlink == 0 && !info.Mode().IsRegular() {
		return fmt.Errorf("invalid generation link destination %s", path)
	}
	if err := os.Rename(candidate, path); err != nil {
		if info != nil && info.IsDir() {
			err = errors.Join(err, os.Rename(legacy, path))
		}
		return err
	}
	if err := syncDirectory(parent); err != nil {
		return fmt.Errorf("generation link %s was replaced but its directory sync failed: %w", path, err)
	}
	if info != nil && info.IsDir() {
		_ = os.RemoveAll(legacy)
	}
	return nil
}
