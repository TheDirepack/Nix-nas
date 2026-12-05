package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"
)

func projectionJSON(value any) ([]byte, error) {
	raw, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

func bindVLANParent(state map[string]any, parent string) ([]byte, error) {
	services, _ := state["services"].(map[string]any)
	profiles, _ := state["networkProfiles"].(map[string]any)
	modified := maps.Clone(state)
	modifiedServices, modifiedProfiles := maps.Clone(services), maps.Clone(profiles)
	modified["services"], modified["networkProfiles"] = modifiedServices, modifiedProfiles
	for id, value := range services {
		service, _ := value.(map[string]any)
		if service["enabled"] == false || service["managed"] == false {
			continue
		}
		profileID, fromProfile := service["networkProfile"].(string)
		policy, _ := service["network"].(map[string]any)
		if fromProfile {
			policy, _ = profiles[profileID].(map[string]any)
		}
		if _, tagged := policy["vlanId"]; !tagged {
			continue
		}
		if parent == "" {
			return nil, errors.New("network.vlanId requires host platform configuration nas.networking.applicationVlanParent")
		}
		if !vlanParentName.MatchString(parent) {
			return nil, errors.New("network vlanParent is not a safe interface name")
		}
		native := maps.Clone(policy)
		native["vlanParent"] = parent
		if fromProfile {
			modifiedProfiles[profileID] = native
		} else {
			nativeService := maps.Clone(service)
			nativeService["network"] = native
			modifiedServices[id] = nativeService
		}
	}
	return json.Marshal(modified)
}

func augmentV2Networks(projection *systemdProjection, network networkEffective, output string, firewall bool) error {
	entries, err := projectPodmanNetworks(network, firewall)
	if err != nil {
		return err
	}
	links := make(map[string]string, len(projection.Manifest.Links))
	for _, link := range projection.Manifest.Links {
		links[link.Target] = link.Source
	}
	for _, entry := range entries {
		path := filepath.Join(output, "quadlet", entry.Reference)
		if _, exists := projection.Files[path]; exists {
			return fmt.Errorf("duplicate Quadlet network target %q", entry.Reference)
		}
		projection.Files[path] = []byte(entry.Source)
		projection.Manifest.QuadletLinks = append(projection.Manifest.QuadletLinks, reconcileLink{Target: entry.Reference, Source: path})
		if entry.Dependency == "" {
			continue
		}
		owner, ok := projection.Files[links[entry.Owner]]
		if !ok {
			return fmt.Errorf("isolated Compose owner %q is missing its generated systemd source", entry.Owner)
		}
		projection.Files[links[entry.Owner]] = append(owner, fmt.Appendf(nil, "\n[Unit]\nRequires=%s\nAfter=%s\n", entry.Dependency, entry.Dependency)...)
	}
	sortProjectionLinks(projection.Manifest.QuadletLinks)
	return nil
}

func sortProjectionLinks(links []reconcileLink) {
	slices.SortFunc(links, func(a, b reconcileLink) int { return strings.Compare(a.Target, b.Target) })
}

func appendSessionProjection(projection *systemdProjection, sessions []projectedSession, output string) error {
	manifest := &projection.Manifest
	for _, entry := range sessions {
		manifest.OwnedUnits = append(manifest.OwnedUnits, entry.Target)
		if entry.Descriptor == nil {
			manifest.StopUnits = append(manifest.StopUnits, entry.Target)
			continue
		}
		target := filepath.Join(output, "units", entry.Target)
		descriptor := filepath.Join(output, "descriptors", entry.ServiceID+".session.json")
		for _, path := range []string{target, descriptor} {
			if _, exists := projection.Files[path]; exists {
				return fmt.Errorf("duplicate generated session path %s", path)
			}
		}
		data, err := projectionJSON(entry.Descriptor)
		if err != nil {
			return err
		}
		projection.Files[target], projection.Files[descriptor] = []byte(entry.Unit), data
		manifest.Links = append(manifest.Links, reconcileLink{Target: entry.Target, Source: target})
		manifest.Fingerprints[entry.Target] = entry.Fingerprint
	}
	sortProjectionLinks(manifest.Links)
	slices.Sort(manifest.OwnedUnits)
	slices.Sort(manifest.StopUnits)
	return nil
}
