package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/v2spec"
)

var nvidiaNode = regexp.MustCompile(`^nvidia([0-9]+)$`)
var nvidiaUUID = regexp.MustCompile(`^GPU-[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$`)
var driverMinor = regexp.MustCompile(`^[0-9]+$`)

type gpuSelector = v2spec.GPUSelector
type gpuInventory = v2spec.GPUInventory
type platformInventory = v2spec.Platform

func listedCDIDevices(ctx context.Context, binary string) map[string]bool {
	call, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()                                                           /*@ as context.CancelSpec @*/
	output, err := exec.CommandContext(call, binary, "cdi", "list").Output() // #nosec G204 G702 -- toolkit path is pinned by Nix
	if err != nil {
		return nil
	}
	listed := make(map[string]bool)
	for _, line := range strings.Split(string(output), "\n") {
		if name := strings.TrimSpace(line); strings.HasPrefix(name, v2spec.NVIDIASelectorPrefix) {
			listed[name] = true
		}
	}
	return listed
}

func preferredCDI(minor int, uuid string, listed map[string]bool) string {
	if uuid != "" {
		if name := v2spec.NVIDIASelectorPrefix + uuid; len(listed) == 0 || listed[name] {
			return name
		}
	}
	if name := v2spec.NVIDIASelectorPrefix + strconv.Itoa(minor); len(listed) == 0 || listed[name] {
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
		if err != nil || minor > 254 || !driverMinor.MatchString(minorText) || !nvidiaUUID.MatchString(uuid) {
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

func loadBasePlatform(path string) (platformInventory, error) {
	var raw /*@@@*/ struct {
		SchemaVersion int              `json:"schemaVersion"`
		Capabilities  map[string]*bool `json:"capabilities"`
	}
	if err := readDescriptor(path, &raw); err != nil {
		return platformInventory{}, err
	}
	if raw.SchemaVersion != 1 || raw.Capabilities == nil {
		return platformInventory{}, errors.New("base platform inventory must be a schemaVersion 1 object with capabilities")
	}
	base := platformInventory{SchemaVersion: 1, Capabilities: make(map[string]bool)}
	for key, value := range raw.Capabilities {
		if value == nil {
			return platformInventory{}, errors.New("base platform inventory capabilities must be boolean")
		}
		base.Capabilities[key] = *value
	}
	return base, nil
}

func probePlatform(ctx context.Context, base platformInventory, drmRoot, devRoot, driverRoot, toolkit string) (platformInventory, error) {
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
		return platformInventory{}, err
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
			gpu.Selectors = append( /*@ perm(1/2), @*/ gpu.Selectors, gpuSelector{Type: "devices", Values: []string{device}})
		}
	}

	entries, err := probeEntries(devRoot)
	if err != nil {
		return platformInventory{}, err
	}
	minors := make(map[int]bool)
	for _, entry := range entries {
		submatch := nvidiaNode.FindStringSubmatch(entry.Name())
		if submatch == nil {
			continue
		}
		minor, err := strconv.Atoi(submatch[1])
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
			sharedPaths = append( /*@ perm(1/2), @*/ sharedPaths, path)
		}
	}
	cdiEnabled := base.Capabilities["gpu-nvidia-cdi"]
	var byMinor map[int]string
	var listed map[string]bool
	if cdiEnabled {
		byMinor, nvidia.MinorByUUID, err = driverIdentities(driverRoot)
		if err != nil {
			return platformInventory{}, err
		}
		listed = listedCDIDevices(ctx, toolkit)
		if len(listed) == 0 || listed[v2spec.NVIDIASelectorPrefix+"all"] {
			nvidia.AllSelector = &gpuSelector{Type: "cdi", Value: v2spec.NVIDIASelectorPrefix + "all"}
		}
	}
	var minorIDs []int
	for id := range minors {
		minorIDs = append( /*@ perm(1/2), @*/ minorIDs, id)
	}
	sort.Ints(minorIDs)
	for _, minor := range minorIDs {
		device := filepath.Join(devRoot, "nvidia"+strconv.Itoa(minor))
		nvidia.Selectors = append( /*@ perm(1/2), @*/ nvidia.Selectors, gpuSelector{Type: "devices", Values: append( /*@ perm(1/2), @*/ []string{device}, sharedPaths...)})
		if cdiEnabled {
			if name := preferredCDI(minor, byMinor[minor], listed); name != "" {
				nvidia.Selectors = append( /*@ perm(1/2), @*/ nvidia.Selectors, gpuSelector{Type: "cdi", Value: name})
			}
		}
	}
	return base, nil
}

func writeJSONFile(path string, value any, mode os.FileMode) error {
	// @ share value
	return writeArtifact(path, mode, func(writer io.Writer) error {
		encoder := json.NewEncoder(writer)
		encoder.SetIndent("", "  ")
		return encoder.Encode(value)
	})
}

// @ func writeStreamSpec(writer io.Writer) error
// @ func writeFileSpec(file *os.File) error

// @ requires write != nil && write implements writeStreamSpec
func writeArtifact(path string, mode os.FileMode, write func(io.Writer) error) error {
	// @ share write
	return publishArtifact(path, mode, func(file *os.File) error { return write(file) /*@ as writeStreamSpec @*/ })
}

// @ requires write != nil && write implements writeFileSpec
func publishArtifact(path string, mode os.FileMode, write func(*os.File) error) error {
	parent := filepath.Dir(path)
	if err := os.MkdirAll(parent, 0o755); err != nil { // #nosec G301 -- the runtime inventory is public
		return err
	}
	file, err := os.CreateTemp(parent, ".nas-v2-*.json")
	if err != nil {
		return err
	}
	defer file.Close()
	defer os.Remove(file.Name())
	err = write(file) /*@ as writeFileSpec @*/
	if err != nil {
		return err
	}
	if err := file.Chmod(mode); err != nil { // #nosec G302 -- caller selects the output policy
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Rename(file.Name(), path); err != nil {
		return err
	}
	return syncArtifactDirectory(parent)
}

func syncArtifactDirectory(parent string) error {
	dir, err := os.Open(parent) // #nosec G304 -- synchronize the parent of the published artifact
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close())
}

func runPlatformProbe(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("nas-v2 platform-probe", flag.ContinueOnError)
	flags.SetOutput(stderr)
	base := flags.String("base", "", "path to the Nix platform inventory")
	output := flags.String("output", "", "path to the runtime platform inventory")
	drm := flags.String("sys-class-drm", "/sys/class/drm", "DRM device metadata directory")
	dev := flags.String("dev-root", "/dev", "host device directory")
	driver := flags.String("proc-nvidia-gpus", "/proc/driver/nvidia/gpus", "NVIDIA driver metadata directory")
	toolkitDefault := os.Getenv("NAS_V2_NVIDIA_CTK_BIN")
	if toolkitDefault == "" {
		toolkitDefault = "nvidia-ctk"
	}
	toolkit := flags.String("nvidia-ctk-bin", toolkitDefault, "NVIDIA container toolkit executable")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			flags.SetOutput(stdout)
			flags.PrintDefaults()
			return 0
		}
		return 2
	}
	if *base == "" || *output == "" || flags.NArg() != 0 {
		fmt.Fprintln(stderr, "usage: nas-v2 platform-probe --base FILE --output FILE")
		return 2
	}
	inventory, err := loadBasePlatform(*base)
	if err == nil {
		inventory, err = probePlatform(ctx, inventory, *drm, *dev, *driver, *toolkit)
	}
	if err == nil {
		if err = ctx.Err(); err == nil {
			err = writeJSONFile(*output, inventory, 0o644)
		}
	}
	if err != nil {
		fmt.Fprintf(stderr, "nas-v2 platform-probe: %v\n", err)
		return 2
	}
	return 0
}
