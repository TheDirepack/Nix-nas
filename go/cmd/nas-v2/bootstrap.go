package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
	"github.com/TheDirepack/Nix-nas/go/internal/v2spec"
)

type seedOptions struct {
	Desired, Source, Marker, Schema, Platform string
}

type seedResult struct {
	Changed  bool   `json:"changed"`
	Reason   string `json:"reason"`
	Services *int   `json:"services,omitempty"`
}

func readDesiredFile(path string) ([]byte, os.FileInfo, error) {
	original, err := os.Lstat(path)
	if err != nil {
		return nil, nil, err
	}
	if !original.Mode().IsRegular() {
		return nil, nil, errors.New("desired authority must be a regular non-symlink file")
	}
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) // #nosec G304 G703 -- caller selects seed/authority; no symlinks at the selected entry
	if err != nil {
		return nil, nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, nil, err
	}
	if !info.Mode().IsRegular() || !os.SameFile(original, info) {
		return nil, nil, errors.New("desired authority changed while it was opened")
	}
	data, err := v2spec.ReadYAML(file)
	return data, info, err
}

func isSeedStub(document map[string]any) bool {
	servicesValue := document["services"]
	services, ok := servicesValue.(map[string]any)
	return len(document) == 2 && document["schemaVersion"] == json.Number("3") && ok && len(services) == 0
}

func removeDurableMarker(path string) error {
	err := os.Remove(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return syncArtifactDirectory(filepath.Dir(path))
}

func lockAuthority(path string, inheritedFD int) (*os.File, error) {
	lockPath := filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+".lock")
	var lock *os.File
	var err error
	if inheritedFD >= 3 {
		syscall.CloseOnExec(inheritedFD)
		lock = os.NewFile(uintptr(inheritedFD), lockPath)
	} else {
		lock, err = os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o600) // #nosec G304 G703 -- root-owned authority lock path
		if err != nil {
			return nil, err
		}
	}
	info, err := lock.Stat()
	if err == nil {
		nameInfo, lookupErr := os.Lstat(lockPath)
		if lookupErr != nil || !info.Mode().IsRegular() || !os.SameFile(info, nameInfo) {
			err = errors.New("authority lock must be the regular lock file for the selected authority")
		}
	}
	if err == nil {
		mode := syscall.LOCK_EX
		if inheritedFD >= 3 {
			mode |= syscall.LOCK_NB
		}
		for {
			err = syscall.Flock(int(lock.Fd()), mode)
			if !errors.Is(err, syscall.EINTR) {
				break
			}
		}
	}
	if err != nil {
		return nil, errors.Join(err, lock.Close())
	}
	return lock, nil
}

func replaceDesiredFile(path string, oldInfo os.FileInfo, current, next []byte) error {
	// @ share next, oldInfo
	verified, found, err := readDesiredFile(path)
	if err != nil || !os.SameFile(oldInfo, found) || !bytes.Equal(current, verified) {
		return errors.New("desired authority changed before replacement")
	}
	return publishArtifact(path, oldInfo.Mode().Perm(), func(file *os.File) error {
		if owner, ok := oldInfo.Sys().(*syscall.Stat_t); ok {
			if err := file.Chown(int(owner.Uid), int(owner.Gid)); err != nil {
				return err
			}
		}
		_, err := file.Write(next)
		return err
	})
}

func seedAuthority(options seedOptions) (seedResult, error) {
	lock, err := lockAuthority(options.Desired, -1)
	if err != nil {
		return seedResult{}, err
	}
	defer lock.Close()
	marker, err := os.Lstat(options.Marker)
	if errors.Is(err, os.ErrNotExist) {
		return seedResult{Reason: "authority-exists"}, nil
	}
	if err != nil {
		return seedResult{}, err
	}
	if !marker.Mode().IsRegular() {
		return seedResult{}, errors.New("seed marker must be a regular file")
	}
	current, oldInfo, err := readDesiredFile(options.Desired)
	if err != nil {
		return seedResult{}, err
	}
	desired, err := v2spec.Parse(current)
	if err != nil {
		return seedResult{}, err
	}
	if !isSeedStub(desired) {
		return seedResult{Reason: "authority-created-concurrently"}, removeDurableMarker(options.Marker)
	}
	rawSeed, _, err := readDesiredFile(options.Source)
	if err != nil {
		return seedResult{}, err
	}
	baseline, err := v2spec.Parse(rawSeed)
	if err != nil {
		return seedResult{}, err
	}
	effective, err := compileDocument(baseline, offlineOptions{schema: options.Schema, platform: options.Platform}, false)
	if err != nil {
		return seedResult{}, err
	}
	if err := replaceDesiredFile(options.Desired, oldInfo, current, rawSeed); err != nil {
		return seedResult{}, err
	}
	if err := removeDurableMarker(options.Marker); err != nil {
		return seedResult{}, err
	}
	servicesValue := effective["services"]
	effectiveServices := servicesValue.(map[string]any)
	services /*@@@*/ := len(effectiveServices)
	return seedResult{Changed: true, Reason: "initial-seed", Services: &services}, nil
}

func runSeed(args []string, stdout, stderr io.Writer) int {
	var options /*@@@*/ seedOptions
	flags := flag.NewFlagSet("seed", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.StringVar(&options.Desired, "desired", "", "desired authority YAML file")
	flags.StringVar(&options.Source, "seed", "", "baseline seed YAML file")
	flags.StringVar(&options.Marker, "marker", "", "one-shot marker file")
	flags.StringVar(&options.Schema, "schema", "", "V3 JSON Schema file")
	flags.StringVar(&options.Platform, "platform", "", "platform capabilities file")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return 2
	}
	for _, value := range []string{options.Desired, options.Source, options.Marker, options.Schema} {
		if _, err := syspath.NewAbs(value); err != nil {
			fmt.Fprintf(stderr, "nas-v2 seed: %v\n", err)
			return 2
		}
	}
	if options.Desired == options.Marker {
		fmt.Fprintln(stderr, "nas-v2 seed: authority and marker paths must be distinct")
		return 2
	}
	result, err := seedAuthority(options)
	if err == nil {
		err = json.NewEncoder(stdout).Encode(result)
	}
	if err != nil {
		fmt.Fprintf(stderr, "nas-v2 seed: %v\n", err)
		return 2
	}
	return 0
}
