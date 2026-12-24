// Package unitplan holds what a generation asks of systemd: the links, the units it owns, starts and stops, and the time it may take.
package unitplan

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"
)

// GenerationsInUse names the generations that live units link to.
func (state *State) GenerationsInUse(root string) Set {
	used := Set{}
	if state == nil {
		return used
	}
	for _, links := range []map[string]string{state.Links, state.QuadletLinks} {
		for _, source := range links {
			if relative, err := filepath.Rel(root, source); err == nil && filepath.IsLocal(relative) {
				name, _, _ := strings.Cut(relative, "/")
				used[name] = true
			}
		}
	}
	return used
}

type Lifecycle struct {
	SchemaVersion            int               `json:"schemaVersion"`
	ActivationTimeoutSeconds *int              `json:"activationTimeoutSeconds,omitempty"`
	OwnedUnits               []string          `json:"ownedUnits"`
	StartUnits               []string          `json:"startUnits"`
	StopUnits                []string          `json:"stopUnits"`
	ReadinessUnits           []string          `json:"readinessUnits"`
	ReadinessOwners          map[string]string `json:"readinessOwners"`
	Fingerprints             map[string]string `json:"fingerprints"`
	// Members maps the owner of a Compose application to its containers.
	Members map[string][]string `json:"members,omitempty"`
	// Skipped maps the applications that could not be projected to the reason.
	Skipped map[string]string `json:"skipped,omitempty"`
}

type Manifest struct {
	Lifecycle
	Links        []Link `json:"links"`
	QuadletLinks []Link `json:"quadletLinks"`
}

type State struct {
	Lifecycle
	Links         map[string]string `json:"links"`
	LinkHashes    map[string]string `json:"linkHashes"`
	QuadletLinks  map[string]string `json:"quadletLinks"`
	QuadletHashes map[string]string `json:"quadletHashes"`
}

type Units struct {
	Owned, Start, Stop, Readiness Set
}

func (lifecycle Lifecycle) Sets() (Units, error) {
	var sets Units
	fields := []struct {
		name    string
		values  []string
		members *Set
	}{
		{"ownedUnits", lifecycle.OwnedUnits, &sets.Owned}, {"startUnits", lifecycle.StartUnits, &sets.Start},
		{"stopUnits", lifecycle.StopUnits, &sets.Stop}, {"readinessUnits", lifecycle.ReadinessUnits, &sets.Readiness},
	}
	for _, field := range fields {
		members := Set{}
		for _, unit := range field.values {
			if !Ownable(unit) {
				return sets, fmt.Errorf("manifest field %s must contain safe unit names", field.name)
			}
			members[unit] = true
		}
		*field.members = members
	}
	for unit := range lifecycle.Fingerprints {
		if !Ownable(unit) {
			return sets, errors.New("manifest contains an invalid runtime fingerprint")
		}
	}
	for gate, owner := range lifecycle.ReadinessOwners {
		if !Ownable(gate) || !Ownable(owner) {
			return sets, errors.New("manifest field readinessOwners must name safe units")
		}
	}
	return sets, nil
}

func (lifecycle Lifecycle) Timeout() (time.Duration, error) {
	if lifecycle.ActivationTimeoutSeconds == nil {
		return DefaultTimeout, nil
	}
	value := *lifecycle.ActivationTimeoutSeconds
	if value < 180 || int64(value) > int64((1<<63-1)/time.Second) {
		return 0, errors.New("invalid activationTimeoutSeconds")
	}
	return time.Duration(value) * time.Second, nil
}
