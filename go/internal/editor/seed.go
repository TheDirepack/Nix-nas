// Package editor changes the desired state after a check of the revision and of the result.
package editor

import (
	"errors"
	"os"
	"os/user"
	"strconv"

	"github.com/TheDirepack/Nix-nas/go/internal/compiler"
	"github.com/TheDirepack/Nix-nas/go/internal/desiredstate"
)

type SeedOptions struct {
	Desired, Source, Group, Schema, Platform string
}

type seedResult struct {
	Changed  bool   `json:"changed"`
	Reason   string `json:"reason"`
	Services *int   `json:"services,omitempty"`
}

// Seed creates the first authority. An existing one always wins.
func Seed(options SeedOptions) (seedResult, error) {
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
	baseline, _, err := compiler.ReadDocument(options.Source)
	if err != nil {
		return seedResult{}, err
	}
	effective, err := compiler.Compile(baseline, compiler.Options{Schema: options.Schema, Platform: options.Platform}, false)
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
