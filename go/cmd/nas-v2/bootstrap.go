package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strconv"

	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
	"github.com/TheDirepack/Nix-nas/go/internal/v2store"
)

type seedOptions struct {
	Desired, Source, Legacy, Group, Schema, Platform string
}

type seedResult struct {
	Changed  bool   `json:"changed"`
	Reason   string `json:"reason"`
	Services *int   `json:"services,omitempty"`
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

// seedAuthority creates the first authority. An existing one always wins.
func seedAuthority(options seedOptions) (seedResult, error) {
	lock, err := v2store.Lock(options.Desired, -1)
	if err != nil {
		return seedResult{}, err
	}
	defer lock.Close()
	if _, err := os.Lstat(options.Desired); err == nil {
		return seedResult{Reason: "authority-exists"}, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return seedResult{}, err
	}
	if options.Legacy != "" {
		moved, err := adoptLegacyAuthority(options.Legacy, options.Desired)
		if err != nil || moved {
			return seedResult{Changed: moved, Reason: "legacy-authority-adopted"}, err
		}
	}
	gid := os.Getegid()
	if options.Group != "" {
		group, err := user.LookupGroup(options.Group)
		if err != nil {
			return seedResult{}, err
		}
		if gid, err = strconv.Atoi(group.Gid); err != nil {
			return seedResult{}, err
		}
	}
	baseline, _, err := readOfflineDocument(options.Source)
	if err != nil {
		return seedResult{}, err
	}
	effective, err := compileDocument(baseline, offlineOptions{schema: options.Schema, platform: options.Platform}, false)
	if err != nil {
		return seedResult{}, err
	}
	files, err := v2store.Applications(baseline)
	if err != nil {
		return seedResult{}, err
	}
	if _, err := v2store.Create(options.Desired, files, gid); err != nil {
		return seedResult{}, err
	}
	services /*@@@*/ := len(statusMap(effective["services"]))
	return seedResult{Changed: true, Reason: "initial-seed", Services: &services}, nil
}

// adoptLegacyAuthority moves the former one-file authority to the current path.
// Its bytes, and so its revision and history, stay the same.
func adoptLegacyAuthority(legacy, desired string) (bool, error) {
	info, err := os.Lstat(legacy)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !info.Mode().IsRegular() {
		return false, errors.New("the former desired authority must be a regular file")
	}
	if err := os.Rename(legacy, desired); err != nil {
		return false, err
	}
	return true, syncArtifactDirectory(filepath.Dir(desired))
}

func runSeed(args []string, stdout, stderr io.Writer) int {
	var options /*@@@*/ seedOptions
	flags := flag.NewFlagSet("seed", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.StringVar(&options.Desired, "desired", "", "desired authority directory")
	flags.StringVar(&options.Source, "seed", "", "baseline seed YAML file")
	flags.StringVar(&options.Legacy, "legacy", "", "former one-file authority to adopt")
	flags.StringVar(&options.Group, "group", "", "group that may read the new authority")
	flags.StringVar(&options.Schema, "schema", "", "V3 JSON Schema file")
	flags.StringVar(&options.Platform, "platform", "", "platform capabilities file")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return 2
	}
	paths := []string{options.Desired, options.Source, options.Schema}
	if options.Legacy != "" {
		paths = append( /*@ perm(1/2), @*/ paths, options.Legacy)
	}
	for _, value := range paths {
		if _, err := syspath.NewAbs(value); err != nil {
			fmt.Fprintf(stderr, "nas-v2 seed: %v\n", err)
			return 2
		}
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
