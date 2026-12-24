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

	"github.com/TheDirepack/Nix-nas/go/internal/appbackup"
	"github.com/TheDirepack/Nix-nas/go/internal/appmodel"
	"github.com/TheDirepack/Nix-nas/go/internal/caddy"
	"github.com/TheDirepack/Nix-nas/go/internal/firewalld"
	"github.com/TheDirepack/Nix-nas/go/internal/inputrule"
	"github.com/TheDirepack/Nix-nas/go/internal/nativerule"
	"github.com/TheDirepack/Nix-nas/go/internal/podman"
	"github.com/TheDirepack/Nix-nas/go/internal/rootedfs"
	"github.com/TheDirepack/Nix-nas/go/internal/routerule"
	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
	"github.com/TheDirepack/Nix-nas/go/internal/systemd"
	"github.com/TheDirepack/Nix-nas/go/internal/unitplan"
)

func projectionJSON(value any) ([]byte, error) {
	raw, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

func projectionJSONFile(path string, mode fs.FileMode, value any) (rootedfs.File, error) {
	data, err := projectionJSON(value)
	return rootedfs.File{Path: path, Data: data, Mode: mode}, err
}

type caddyApplyOptions struct {
	output, executable, lanHost, upstream, authentikPath string
	identityRegistry, proxyPolicy                        string
}

// readCaddyProjectionPolicy also returns the shared proxy policy, which the
// generated file needs only for its validation.
func readCaddyProjectionPolicy(options caddyApplyOptions) (caddy.Policy, []byte, error) {
	policy := caddy.Policy{Upstream: options.upstream}
	if !inputrule.Hostname(options.lanHost) || !nativerule.SafeCaddyWord(options.upstream) ||
		!strings.HasPrefix(options.authentikPath, "/") || !nativerule.SafeDirectiveValue(options.authentikPath) {
		return policy, nil, errors.New("invalid appliance hostname, Authentik upstream or Authentik path")
	}
	if err := statefile.ReadDescriptor(options.identityRegistry, &policy.IdentityHeaders); err != nil {
		return policy, nil, err
	}
	if len(policy.IdentityHeaders) == 0 || !routerule.Covers(policy.IdentityHeaders) ||
		slices.ContainsFunc(policy.IdentityHeaders, func(header string) bool {
			return !nativerule.SafeHeaderName(header)
		}) {
		return policy, nil, errors.New("invalid trusted identity header registry")
	}
	sharedPath, err := filepath.EvalSymlinks(options.proxyPolicy)
	if err != nil {
		return policy, nil, err
	}
	shared, err := statefile.Read(sharedPath, true)
	return policy, shared, err
}

func applyCaddyProjection(ctx context.Context, raw []byte, config caddyApplyOptions) (rootedfs.File, error) {
	var state caddy.State
	if err := json.Unmarshal(raw, &state); err != nil {
		return rootedfs.File{}, err
	}
	policy, shared, err := readCaddyProjectionPolicy(config)
	if err != nil {
		return rootedfs.File{}, err
	}
	source, err := policy.Render(state, config.lanHost)
	if err != nil {
		return rootedfs.File{}, err
	}
	content := []byte(source)
	if err := caddy.Validate(ctx, config.executable, config.lanHost, shared, content); err != nil {
		return rootedfs.File{}, err
	}
	return rootedfs.File{Path: config.output, Data: content, Mode: 0o644}, nil
}

func applyPortalProjection(raw []byte, path string) (rootedfs.File, error) {
	var state portalEffective
	if err := json.Unmarshal(raw, &state); err != nil {
		return rootedfs.File{}, err
	}
	portal, err := projectPortal(state)
	if err != nil {
		return rootedfs.File{}, err
	}
	return projectionJSONFile(path, 0o644, portal)
}

func applyBackupProjection(raw []byte, inventory, paths string) ([]rootedfs.File, error) {
	effective, err := appbackup.Decode(raw)
	if err != nil {
		return nil, err
	}
	projection, err := appbackup.Project(effective)
	if err != nil {
		return nil, err
	}
	inventoryFile, err := projectionJSONFile(inventory, 0o640, projection.Inventory)
	if err != nil {
		return nil, err
	}
	return []rootedfs.File{inventoryFile, {Path: paths, Data: []byte(projection.Paths), Mode: 0o640}}, nil
}

func applyFirewalldProjection(network appmodel.Network, path, zone string) ([]rootedfs.File, error) {
	if !firewalld.SafeZone(zone) {
		return nil, fmt.Errorf("unsafe firewalld LAN zone name %q", zone)
	}
	projection := firewalld.New()
	if err := projection.AddAppliance(zone); err != nil {
		return nil, err
	}
	if err := projection.AddApplications(network, zone); err != nil {
		return nil, err
	}
	manifest, err := projectionJSONFile(filepath.Join(path, "manifest.json"), 0o640, projection.Manifest())
	if err != nil {
		return nil, err
	}
	return []rootedfs.File{manifest}, nil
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
		if !inputrule.Interface(parent) {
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

func augmentV2Networks(projection *systemdProjection, network appmodel.Network, output string, firewall bool) error {
	entries, err := podman.ProjectNetworks(network, firewall)
	if err != nil {
		return err
	}
	for i := 0; i < len(entries); i++ {
		entry := entries[i]
		path := filepath.Join(output, "quadlet", entry.Reference)
		if _, present := projection.Files[path]; present {
			return fmt.Errorf("duplicate Quadlet network target %q", entry.Reference)
		}
		projection.Files[path] = []byte(entry.Source)
		projection.Manifest.QuadletLinks = append(projection.Manifest.QuadletLinks, unitplan.Link{Target: entry.Reference, Source: path})
	}
	sortProjectionLinks(projection.Manifest.QuadletLinks)
	return nil
}

func sortProjectionLinks(links []unitplan.Link) {
	slices.SortFunc(links, func(a, b unitplan.Link) int { return strings.Compare(a.Target, b.Target) })
}

func applySourceWatches(ctx context.Context, projection *systemdProjection, networkRaw []byte, options systemdProjectionOptions, analyzer string) error {
	var state struct {
		Services map[string]systemd.WatchedService
	}
	if err := json.Unmarshal(networkRaw, &state); err != nil {
		return err
	}
	watches, err := systemd.SourceWatches(options.appRoot, state.Services, projection.Manifest.Skipped)
	if err != nil {
		return err
	}
	if analyzer != "" {
		if err := systemd.VerifySourceWatches(ctx, analyzer, watches); err != nil {
			return err
		}
	}
	for _, name := range slices.Sorted(maps.Keys(watches)) {
		path := filepath.Join(options.output, "units", name)
		if _, present := projection.Files[path]; present {
			return fmt.Errorf("duplicate systemd source watch target %q", name)
		}
		projection.Files[path] = []byte(watches[name])
		manifest := &projection.Manifest
		manifest.Links = append(manifest.Links, unitplan.Link{Target: name, Source: path})
		manifest.OwnedUnits = append(manifest.OwnedUnits, name)
		manifest.StartUnits = append(manifest.StartUnits, name)
	}
	sortProjectionLinks(projection.Manifest.Links)
	slices.Sort(projection.Manifest.OwnedUnits)
	slices.Sort(projection.Manifest.StartUnits)
	projection.Manifest.OwnedUnits = slices.Compact(projection.Manifest.OwnedUnits)
	projection.Manifest.StartUnits = slices.Compact(projection.Manifest.StartUnits)
	return nil
}

func appendSessionProjection(projection *systemdProjection, sessions []podman.ProjectedSession, output string) error {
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
			if _, present := projection.Files[path]; present {
				return fmt.Errorf("duplicate generated session path %s", path)
			}
		}
		data, err := projectionJSON(entry.Descriptor)
		if err != nil {
			return err
		}
		projection.Files[target], projection.Files[descriptor] = []byte(entry.Unit), data
		manifest.Links = append(manifest.Links, unitplan.Link{Target: entry.Target, Source: target})
		manifest.Fingerprints[entry.Target] = entry.Fingerprint
	}
	sortProjectionLinks(manifest.Links)
	slices.Sort(manifest.OwnedUnits)
	slices.Sort(manifest.StopUnits)
	return nil
}

func applySystemdProjection(ctx context.Context, raw []byte, network appmodel.Network, options systemdProjectionOptions,
	tools systemdValidationTools, firewalld bool) ([]rootedfs.File, error) {
	projection, err := projectSystemd(raw, options)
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
	files := make([]rootedfs.File, 0, len(projection.Files)+1)
	for _, path := range slices.Sorted(maps.Keys(projection.Files)) {
		files = append(files, rootedfs.File{Path: path, Data: projection.Files[path], Mode: 0o644})
	}
	manifest, err := projectionJSONFile(filepath.Join(options.output, "manifest.json"), 0o644, projection.Manifest)
	if err != nil {
		return nil, err
	}
	return append(files, manifest), nil
}
