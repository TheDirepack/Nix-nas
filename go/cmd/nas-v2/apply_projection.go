package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"path/filepath"
	"slices"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/routerule"
	"github.com/TheDirepack/Nix-nas/go/internal/v2apply"
	"github.com/TheDirepack/Nix-nas/go/internal/v2request"
)

func projectionJSON(value any) ([]byte, error) {
	raw, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return nil, err
	}
	return append( /*@ perm(1/2), @*/ raw, '\n'), nil
}

func projectionJSONFile(path string, mode fs.FileMode, value any) (v2apply.File, error) {
	data, err := projectionJSON(value)
	return v2apply.File{Path: path, Data: data, Mode: mode}, err
}

type caddyApplyOptions struct {
	output, executable, lanHost, upstream, authentikPath, adminGroup string
	identityRegistry, probePolicy                                    string
}

func readCaddyProjectionPolicy(options caddyApplyOptions) (caddyPolicy, []byte, error) {
	policy /*@@@*/ := caddyPolicy{upstream: options.upstream, adminGroup: options.adminGroup}
	if !routerule.AdminGroupOK(options.adminGroup) {
		return policy, nil, errInvalidAdminGroup
	}
	if !caddyHostname.MatchString(options.lanHost) || !safeCaddyAddress(options.upstream) ||
		!strings.HasPrefix(options.authentikPath, "/") || !v2request.SafeDirectiveValue(options.authentikPath) {
		return policy, nil, errors.New("invalid appliance hostname, Authentik upstream or Authentik path")
	}
	if err := readDescriptor(options.identityRegistry, &policy.identityHeaders); err != nil {
		return policy, nil, err
	}
	if len(policy.identityHeaders) == 0 || !routerule.Covers(policy.identityHeaders) ||
		slices.ContainsFunc(policy.identityHeaders, func(header string) bool {
			return !caddyHeaderName.MatchString(header)
		}) {
		return policy, nil, errors.New("invalid trusted identity header registry")
	}
	probePath, err := filepath.EvalSymlinks(options.probePolicy)
	if err != nil {
		return policy, nil, err
	}
	probes, err := readReconcileFile(probePath, true)
	if err == nil {
		policy.probes = strings.Split(strings.TrimSuffix(string(probes), "\n"), "\n")
	}
	return policy, probes, err
}

func applyCaddyProjection(ctx context.Context, raw []byte, config caddyApplyOptions) (v2apply.File, error) {
	var state /*@@@*/ caddyEffective
	if err := json.Unmarshal(raw, &state); err != nil {
		return v2apply.File{}, err
	}
	policy, probes, err := readCaddyProjectionPolicy(config)
	if err != nil {
		return v2apply.File{}, err
	}
	source, err := policy.render(state, config.lanHost)
	if err != nil {
		return v2apply.File{}, err
	}
	content := []byte(source)
	if err := validateNativeArtifact(ctx, config.executable, "caddy-validate", config.lanHost, probes, content); err != nil {
		return v2apply.File{}, err
	}
	return v2apply.File{Path: config.output, Data: content, Mode: 0o644}, nil
}

func applyPortalProjection(raw []byte, path, adminGroup string) (v2apply.File, error) {
	var state /*@@@*/ portalEffective
	if err := json.Unmarshal(raw, &state); err != nil {
		return v2apply.File{}, err
	}
	portal, err := projectPortal(state, adminGroup)
	if err != nil {
		return v2apply.File{}, err
	}
	return projectionJSONFile(path, 0o644, portal)
}

func applyBackupProjection(raw []byte, inventory, paths string) ([]v2apply.File, error) {
	var effective /*@@@*/ backupEffective
	if err := json.Unmarshal(raw, &effective); err != nil {
		return nil, err
	}
	projection, err := projectBackup(effective)
	if err != nil {
		return nil, err
	}
	inventoryFile, err := projectionJSONFile(inventory, 0o640, projection.Inventory)
	if err != nil {
		return nil, err
	}
	return []v2apply.File{inventoryFile, {Path: paths, Data: []byte(projection.Paths), Mode: 0o640}}, nil
}

func applyFirewalldProjection(network networkEffective, path, zone string) ([]v2apply.File, error) {
	if !firewallZoneName.MatchString(zone) {
		return nil, fmt.Errorf("unsafe firewalld LAN zone name %q", zone)
	}
	projection /*@@@*/ := nativeFirewallProjection{objects: map[string]any{}, owners: []nativeOwner{}}
	if err := projection.addRemoteAdmin(zone); err != nil {
		return nil, err
	}
	if err := projection.serveApplications(network, zone); err != nil {
		return nil, err
	}
	manifest, err := projectionJSONFile(filepath.Join(path, "manifest.json"), 0o640, projection.output())
	if err != nil {
		return nil, err
	}
	return []v2apply.File{manifest}, nil
}

func bindVLANParent(state map[string]any, parent string) ([]byte, error) {
	servicesValue := state["services"]
	services, _ := servicesValue.(map[string]any)
	networkProfilesValue := state["networkProfiles"]
	profiles, _ := networkProfilesValue.(map[string]any)
	modified := maps.Clone(state)
	modifiedServices, modifiedProfiles := maps.Clone(services), maps.Clone(profiles)
	modified["services"], modified["networkProfiles"] = modifiedServices, modifiedProfiles
	for id, value := range services {
		service, _ := value.(map[string]any)
		if service["enabled"] == false || service["managed"] == false {
			continue
		}
		networkProfileValue := service["networkProfile"]
		profileID, fromProfile := networkProfileValue.(string)
		networkValue := service["network"]
		policy, _ := networkValue.(map[string]any)
		if fromProfile {
			profileValue := profiles[profileID]
			policy, _ = profileValue.(map[string]any)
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
	for i := 0; i < len(entries); i++ {
		entry := entries[i]
		path := filepath.Join(output, "quadlet", entry.Reference)
		if _, present := projection.Files[path]; present {
			return fmt.Errorf("duplicate Quadlet network target %q", entry.Reference)
		}
		projection.Files[path] = []byte(entry.Source)
		projection.Manifest.QuadletLinks = append( /*@ perm(1/2), @*/ projection.Manifest.QuadletLinks, reconcileLink{Target: entry.Reference, Source: path})
		if entry.Dependency == "" {
			continue
		}
		owner, ok := projection.Files[links[entry.Owner]]
		if !ok {
			return fmt.Errorf("isolated Compose owner %q is missing its generated systemd source", entry.Owner)
		}
		projection.Files[links[entry.Owner]] = append( /*@ perm(1/2), @*/ owner, fmt.Appendf(nil, "\n[Unit]\nRequires=%s\nAfter=%s\n", entry.Dependency, entry.Dependency)...)
	}
	sortProjectionLinks(projection.Manifest.QuadletLinks)
	return nil
}

func sortProjectionLinks(links []reconcileLink) {
	slices.SortFunc(links, func(a, b reconcileLink) int { return strings.Compare(a.Target, b.Target) })
}

func applySourceWatches(ctx context.Context, projection *systemdProjection, networkRaw []byte, options systemdProjectionOptions, analyzer string) error {
	var state /*@@@*/ struct{ Services map[string]sourceWatchService }
	if err := json.Unmarshal(networkRaw, &state); err != nil {
		return err
	}
	watches, err := sourceWatchUnits(options.appRoot, state.Services)
	if err != nil {
		return err
	}
	if analyzer != "" {
		if err := verifySourceWatchUnits(ctx, analyzer, watches); err != nil {
			return err
		}
	}
	for _, name := range sortedStringKeys(watches) {
		path := filepath.Join(options.output, "units", name)
		if _, present := projection.Files[path]; present {
			return fmt.Errorf("duplicate systemd source watch target %q", name)
		}
		projection.Files[path] = []byte(watches[name])
		manifest := &projection.Manifest
		manifest.Links = append( /*@ perm(1/2), @*/ manifest.Links, reconcileLink{Target: name, Source: path})
		manifest.OwnedUnits = append( /*@ perm(1/2), @*/ manifest.OwnedUnits, name)
		manifest.StartUnits = append( /*@ perm(1/2), @*/ manifest.StartUnits, name)
	}
	sortProjectionLinks(projection.Manifest.Links)
	slices.Sort(projection.Manifest.OwnedUnits)
	slices.Sort(projection.Manifest.StartUnits)
	projection.Manifest.OwnedUnits = slices.Compact(projection.Manifest.OwnedUnits)
	projection.Manifest.StartUnits = slices.Compact(projection.Manifest.StartUnits)
	return nil
}

func appendSessionProjection(projection *systemdProjection, sessions []projectedSession, output string) error {
	manifest := &projection.Manifest
	for _, entry := range sessions {
		manifest.OwnedUnits = append( /*@ perm(1/2), @*/ manifest.OwnedUnits, entry.Target)
		if entry.Descriptor == nil {
			manifest.StopUnits = append( /*@ perm(1/2), @*/ manifest.StopUnits, entry.Target)
			continue
		}
		target := filepath.Join(output, "units", entry.Target)
		descriptor := filepath.Join(output, "descriptors", entry.ServiceID+".session.json")
		for _, path := range []string{target, descriptor} {
			if _, present := projection.Files[path]; present {
				return fmt.Errorf("duplicate generated session path %s", path)
			}
		}
		data, err := projectionJSON(entry.Descriptor)
		if err != nil {
			return err
		}
		projection.Files[target], projection.Files[descriptor] = []byte(entry.Unit), data
		manifest.Links = append( /*@ perm(1/2), @*/ manifest.Links, reconcileLink{Target: entry.Target, Source: target})
		manifest.Fingerprints[entry.Target] = entry.Fingerprint
	}
	sortProjectionLinks(manifest.Links)
	slices.Sort(manifest.OwnedUnits)
	slices.Sort(manifest.StopUnits)
	return nil
}

func applySystemdProjection(ctx context.Context, raw []byte, network networkEffective, options systemdProjectionOptions,
	tools systemdValidationTools, firewalld bool) ([]v2apply.File, error) {
	projection /*@@@*/, err := projectSystemd(ctx, raw, options)
	if err != nil {
		return nil, err
	}
	if err := augmentV2Networks(&projection, network, options.output, firewalld); err != nil {
		return nil, err
	}
	if err := applySourceWatches(ctx, &projection, raw, options, tools.analyzer); err != nil {
		return nil, err
	}
	if err := verifySystemdProjection(ctx, tools, projection.Files, false); err != nil {
		return nil, err
	}
	files := make([]v2apply.File, 0, len(projection.Files)+1)
	for _, path := range sortedFileNames(projection.Files) {
		files = append( /*@ perm(1/2), @*/ files, v2apply.File{Path: path, Data: projection.Files[path], Mode: 0o644})
	}
	manifest, err := projectionJSONFile(filepath.Join(options.output, "manifest.json"), 0o644, projection.Manifest)
	if err != nil {
		return nil, err
	}
	return append( /*@ perm(1/2), @*/ files, manifest), nil
}
