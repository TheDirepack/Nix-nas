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

	"github.com/TheDirepack/Nix-nas/go/internal/desiredstate"
	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

type seedOptions struct {
	Desired, Source, Group, Schema, Platform string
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
	return nascommon.FsyncDirectory(filepath.Dir(path))
}

// seedAuthority creates the first authority. An existing one always wins.
func seedAuthority(options seedOptions) (seedResult, error) {
	lock, err := desiredstate.Lock(options.Desired, -1)
	if err != nil {
		return seedResult{}, err
	}
	defer lock.Close()
	if _, err := os.Lstat(options.Desired); err == nil {
		return seedResult{Reason: "authority-exists"}, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return seedResult{}, err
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
	files, err := desiredstate.Applications(baseline)
	if err != nil {
		return seedResult{}, err
	}
	if _, err := desiredstate.Create(options.Desired, files, gid); err != nil {
		return seedResult{}, err
	}
	services := len(statusMap(effective["services"]))
	return seedResult{Changed: true, Reason: "initial-seed", Services: &services}, nil
}

func runSeed(args []string, stdout, stderr io.Writer) int {
	var options seedOptions
	flags := flag.NewFlagSet("seed", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.StringVar(&options.Desired, "desired", "", "desired authority directory")
	flags.StringVar(&options.Source, "seed", "", "baseline seed YAML file")
	flags.StringVar(&options.Group, "group", "", "group that may read the new authority")
	flags.StringVar(&options.Schema, "schema", "", "V3 JSON Schema file")
	flags.StringVar(&options.Platform, "platform", "", "platform capabilities file")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return 2
	}
	paths := []string{options.Desired, options.Source, options.Schema}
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
