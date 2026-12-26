// Package platform reports the accelerators of this host.
package platform

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/appspec"
	"github.com/TheDirepack/Nix-nas/go/internal/firewallrule"
	"github.com/TheDirepack/Nix-nas/go/internal/inputrule"
	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
)

type gpuSelector = appspec.GPUSelector

type gpuInventory = appspec.GPUInventory

type Inventory = appspec.Platform

func listedCDIDevices(ctx context.Context, binary string) map[string]bool {
	call, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	output, err := exec.CommandContext(call, binary, "cdi", "list").Output() // #nosec G204 G702 -- toolkit path is pinned by Nix
	if err != nil {
		return nil
	}
	listed := make(map[string]bool)
	for _, line := range strings.Split(string(output), "\n") {
		if name := strings.TrimSpace(line); strings.HasPrefix(name, appspec.NVIDIASelectorPrefix) {
			listed[name] = true
		}
	}
	return listed
}

func preferredCDI(minor int, uuid string, listed map[string]bool) string {
	if uuid != "" {
		if name := appspec.NVIDIASelectorPrefix + uuid; len(listed) == 0 || listed[name] {
			return name
		}
	}
	if name := appspec.NVIDIASelectorPrefix + strconv.Itoa(minor); len(listed) == 0 || listed[name] {
		return name
	}
	return ""
}

func probeEntries(dir string) ([]os.DirEntry, error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return entries, err
}

func driverIdentities(dir string) (map[int]string, map[string]int, error) {
	entries, err := probeEntries(dir)
	if err != nil {
		return nil, nil, err
	}
	byMinor := make(map[int]string)
	byUUID := make(map[string]int)
	for _, entry := range entries {
		raw, err := os.ReadFile(filepath.Join(dir, entry.Name(), "information")) // #nosec G304 -- NVIDIA driver's information file
		if err != nil {
			continue
		}
		fields := make(map[string]string)
		for _, line := range strings.Split(string(raw), "\n") {
			if key, value, found := strings.Cut(line, ":"); found {
				fields[key] = strings.TrimSpace(value)
			}
		}
		minorText := fields["Device Minor"]
		minor, err := strconv.Atoi(minorText)
		uuid := fields["GPU UUID"]
		if err != nil || minor > 254 || !inputrule.Word(minorText, inputrule.Digits, inputrule.Digits, 3) || !strings.HasPrefix(uuid, "GPU-") || !inputrule.UUID(uuid[4:], inputrule.Hex) {
			continue
		}
		if _, found := byMinor[minor]; found {
			return nil, nil, errors.New("duplicate NVIDIA GPU minor in driver metadata")
		}
		if _, found := byUUID[uuid]; found {
			return nil, nil, errors.New("duplicate NVIDIA GPU UUID in driver metadata")
		}
		byMinor[minor], byUUID[uuid] = uuid, minor
	}
	return byMinor, byUUID, nil
}

func LoadBase(path string) (Inventory, error) {
	var raw struct {
		SchemaVersion int                             `json:"schemaVersion"`
		Capabilities  map[string]*bool                `json:"capabilities"`
		Networks      map[string]firewallrule.Network `json:"networks"`
		PublicHost    string                          `json:"publicHost"`
	}
	if err := statefile.ReadDescriptor(path, &raw); err != nil {
		return Inventory{}, err
	}
	if raw.SchemaVersion != 1 || raw.Capabilities == nil {
		return Inventory{}, errors.New("base platform inventory must be a schemaVersion 1 object with capabilities")
	}
	base := Inventory{SchemaVersion: 1, Capabilities: make(map[string]bool), Networks: raw.Networks, PublicHost: raw.PublicHost}
	for key, value := range raw.Capabilities {
		if value == nil {
			return Inventory{}, errors.New("base platform inventory capabilities must be boolean")
		}
		base.Capabilities[key] = *value
	}
	return base, nil
}

func Probe(ctx context.Context, base Inventory, drmRoot, devRoot, driverRoot, toolkit string) (Inventory, error) {
	base.Accelerators = make(map[string]*gpuInventory)
	for _, vendor := range []string{"NVIDIA", "AMD", "Intel"} {
		base.Accelerators[vendor] = &gpuInventory{
			Configured: base.Capabilities["gpu-"+strings.ToLower(vendor)],
			Selectors:  []gpuSelector{},
		}
	}
	vendors := map[string]string{"0x1002": "AMD", "0x8086": "Intel", "0x10de": "NVIDIA"}
	drm, err := probeEntries(drmRoot)
	if err != nil {
		return Inventory{}, err
	}
	for _, entry := range drm {
		name := entry.Name()
		if !strings.HasPrefix(name, "renderD") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(drmRoot, name, "device", "vendor")) // #nosec G304 -- DRM vendor metadata
		if err != nil {
			continue
		}
		vendor := vendors[strings.ToLower(strings.TrimSpace(string(raw)))]
		device := filepath.Join(devRoot, "dri", name)
		gpu := base.Accelerators[vendor]
		if _, err := os.Stat(device); err == nil && gpu != nil {
			gpu.Selectors = append(gpu.Selectors, gpuSelector{Type: "devices", Values: []string{device}})
		}
	}

	entries, err := probeEntries(devRoot)
	if err != nil {
		return Inventory{}, err
	}
	minors := make(map[int]bool)
	for _, entry := range entries {
		number, ok := strings.CutPrefix(entry.Name(), "nvidia")
		if !ok || !inputrule.Word(number, inputrule.Digits, inputrule.Digits, 3) {
			continue
		}
		minor, err := strconv.Atoi(number)
		if err != nil {
			continue
		}
		if _, err := os.Stat(filepath.Join(devRoot, entry.Name())); err == nil {
			minors[minor] = true
		}
	}
	if len(minors) == 0 {
		return base, nil
	}
	nvidia := base.Accelerators["NVIDIA"]
	nvidia.Selectors = []gpuSelector{}
	var sharedPaths []string
	for _, name := range []string{"nvidiactl", "nvidia-uvm", "nvidia-uvm-tools", "nvidia-modeset"} {
		path := filepath.Join(devRoot, name)
		if _, err := os.Stat(path); err == nil {
			sharedPaths = append(sharedPaths, path)
		}
	}
	cdiEnabled := base.Capabilities["gpu-nvidia-cdi"]
	var byMinor map[int]string
	var listed map[string]bool
	if cdiEnabled {
		byMinor, nvidia.MinorByUUID, err = driverIdentities(driverRoot)
		if err != nil {
			return Inventory{}, err
		}
		listed = listedCDIDevices(ctx, toolkit)
		if len(listed) == 0 || listed[appspec.NVIDIASelectorPrefix+"all"] {
			nvidia.AllSelector = &gpuSelector{Type: "cdi", Value: appspec.NVIDIASelectorPrefix + "all"}
		}
	}
	var minorIDs []int
	for id := range minors {
		minorIDs = append(minorIDs, id)
	}
	sort.Ints(minorIDs)
	for _, minor := range minorIDs {
		device := filepath.Join(devRoot, "nvidia"+strconv.Itoa(minor))
		nvidia.Selectors = append(nvidia.Selectors, gpuSelector{Type: "devices", Values: append([]string{device}, sharedPaths...)})
		if cdiEnabled {
			if name := preferredCDI(minor, byMinor[minor], listed); name != "" {
				nvidia.Selectors = append(nvidia.Selectors, gpuSelector{Type: "cdi", Value: name})
			}
		}
	}
	return base, nil
}
