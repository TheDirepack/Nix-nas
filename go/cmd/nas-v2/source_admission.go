package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/appmodel"
	"github.com/TheDirepack/Nix-nas/go/internal/appspec"
	"github.com/TheDirepack/Nix-nas/go/internal/claimrule"
	"github.com/TheDirepack/Nix-nas/go/internal/inputrule"
)

// An application may bring a Quadlet, Compose or libvirt source. These lists
// are what it may say there. Host paths, devices, networks and privileges are
// declared in the V2 document, where they are checked and shown for review.

// quadletSourceKeys are the keys of each section of a .container source.
var quadletSourceKeys = map[string][]string{
	"Unit": {
		"After", "Before", "ConditionPathExists", "Description", "Documentation",
		"StartLimitBurst", "StartLimitIntervalSec",
	},
	"Container": {
		"DropCapability", "Entrypoint", "Environment", "Exec", "Group", "HealthCmd", "HealthInterval",
		"HealthOnFailure", "HealthRetries", "HealthStartPeriod", "HealthStartupCmd", "HealthStartupInterval",
		"HealthStartupRetries", "HealthStartupSuccess", "HealthStartupTimeout", "HealthTimeout", "HostName",
		"Image", "Label", "NoNewPrivileges", "Notify", "Pull", "ReadOnly", "ReadOnlyTmpfs", "RunInit",
		"ShmSize", "StopSignal", "StopTimeout", "Timezone", "Tmpfs", "Ulimit", "User", "Volume", "WorkingDir",
	},
	"Service": {
		"CPUQuota", "CPUWeight", "IOWeight", "MemoryHigh", "MemoryMax", "Restart", "RestartMaxDelaySec",
		"RestartPreventExitStatus", "RestartSec", "RestartSteps", "SuccessExitStatus", "TasksMax",
		"TimeoutStartSec", "TimeoutStopSec",
	},
}

// strictQuadletKeys are the admitted keys that a strict sandbox sets itself.
var strictQuadletKeys = []string{"DropCapability", "NoNewPrivileges", "ReadOnly", "Tmpfs", "Volume"}

type sourceEntry struct{ section, key, value string }

// splitQuadletSource reads the sections of a source. It refuses every line
// that systemd and Podman could read in different ways.
func splitQuadletSource(text string) (map[string]string, []sourceEntry, error) {
	bodies := map[string]string{}
	var entries []sourceEntry
	section, continued := "", false
	for number, line := range strings.Split(text, "\n") {
		fault := func(detail string) (map[string]string, []sourceEntry, error) {
			return nil, nil, fmt.Errorf("Quadlet source line %d %s", number+1, detail)
		}
		trimmed := strings.Trim(line, " \t")
		special := trimmed == "" || strings.ContainsRune("#;[", rune(trimmed[0]))
		_, assigns := inputrule.UnknownKey(trimmed, nil)
		switch {
		case continued && (special || assigns > 0):
			return fault("follows a trailing backslash and looks like a line of its own")
		case special && strings.HasPrefix(trimmed, "["):
			section = strings.TrimSuffix(trimmed[1:], "]")
			if _, known := quadletSourceKeys[section]; !known || len(trimmed) != len(section)+2 {
				return fault("opens a section that managed Quadlet sources may not contain: " + trimmed)
			}
		case special:
			continue
		case !continued:
			key, value, _ := strings.Cut(trimmed, "=")
			if assigns == 0 || section == "" {
				return fault("is not a key of a section")
			}
			entries = append(entries, sourceEntry{section, strings.TrimRight(key, " \t"), strings.TrimLeft(value, " \t")})
		}
		if !special {
			bodies[section] += trimmed + "\n"
		}
		continued = !special && strings.HasSuffix(trimmed, `\`)
	}
	if continued {
		return nil, nil, errors.New("Quadlet source ends with a backslash, which would join it to the policy of V2")
	}
	return bodies, entries, nil
}

func checkQuadletSource(text string, strict bool) error {
	bodies, entries, err := splitQuadletSource(text)
	if err != nil {
		return err
	}
	for _, section := range slices.Sorted(maps.Keys(bodies)) {
		body := bodies[section]
		if from, to := inputrule.UnknownKey(body, quadletSourceKeys[section]); to != 0 {
			return fmt.Errorf("managed Quadlet sources may not set %s in [%s]; declare networks, ports, devices, storage and privileges in V2", body[from:to], section)
		}
	}
	for _, entry := range entries {
		if strict && slices.Contains(strictQuadletKeys, entry.key) {
			return errors.New("managed Quadlet source declares container security fields that conflict with V2 strict sandboxing")
		}
		if entry.section != "Container" {
			continue
		}
		switch entry.key {
		case "Image":
			if !inputrule.Image(entry.value) {
				return errors.New("Quadlet source Image is not an image reference")
			}
		case "Volume":
			if _, named := inputrule.NamedVolume(entry.value); !named {
				return fmt.Errorf("Quadlet source volume %q is not a named volume; attach host paths as V2 storage", entry.value)
			}
		}
	}
	return nil
}

// checkSources applies the admission of every enabled service to its source, so
// that an update can refuse before it activates.
func checkSources(effective map[string]any, appRoot string) error {
	faults, err := sourceFaults(effective, appRoot)
	if err != nil {
		return err
	}
	ordered := make([]error, 0, len(faults))
	for _, id := range slices.Sorted(maps.Keys(faults)) {
		ordered = append(ordered, faults[id])
	}
	return errors.Join(ordered...)
}

// checkUnits generates the units of every application and discards them. An
// edit that no apply can carry out is then refused before it is saved. An
// application whose source is absent is skipped: the source may follow later.
func checkUnits(effective map[string]any, appRoot string) error {
	faults, err := sourceFaults(effective, appRoot)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(effective)
	if err != nil {
		return err
	}
	const tools = "/run/current-system/sw/bin/"
	_, err = projectSystemd(raw, systemdProjectionOptions{
		output: "/run/nas-control/systemd", appRoot: appRoot,
		runner: tools + "nas-v2", systemctl: tools + "systemctl", virsh: tools + "virsh", podman: tools + "podman",
		tolerated: func(id string) bool { return faults[id] != nil },
	})
	return err
}

func sourceFaults(effective map[string]any, appRoot string) (map[string]error, error) {
	raw, err := json.Marshal(effective)
	if err != nil {
		return nil, err
	}
	var state struct {
		Services map[string]struct {
			Enabled bool
			Runtime struct {
				Type, Source, Image string
				appmodel.PythonRuntime
			}
			Sandbox appmodel.Sandbox
		}
	}
	var machines vmProjectEffective
	if err := errors.Join(json.Unmarshal(raw, &state), json.Unmarshal(raw, &machines)); err != nil {
		return nil, err
	}
	faults := map[string]error{}
	for _, id := range slices.Sorted(maps.Keys(state.Services)) {
		service := state.Services[id]
		if !service.Enabled {
			continue
		}
		var err error
		switch service.Runtime.Type {
		case "quadlet":
			var text string
			if text, err = readQuadletSource(appRoot, id, service.Runtime.Source); err == nil {
				err = checkQuadletSource(text, service.Sandbox.Mode == "strict")
			}
		case "python":
			var source pythonSource
			if source, err = readPythonSource(appRoot, id, service.Runtime.Source); err == nil {
				_, err = source.containerfile(service.Runtime.Image, service.Runtime.PythonRuntime)
			}
		case "compose":
			_, err = readComposeSource(appRoot, id, service.Runtime.Source)
		case "vm":
			_, err = projectVM(machines, id, appRoot)
		}
		if err != nil {
			faults[id] = fmt.Errorf("service %q: %w", id, err)
		}
	}
	return faults, nil
}

// vmForbidden are elements that give a guest, or the author of its XML, the
// host: arbitrary QEMU arguments, programs, devices, directories and labels.
var vmForbidden = []string{
	"bootloader", "bootloader_args", "commandline", "emulator", "filesystem", "hostdev", "init", "initarg",
	"script", "seclabel", "shmem", "smartcard",
}

var vmCharacterTypes = []string{"dbus", "null", "pty", "qemu-vdagent", "spiceport", "spicevmc", "stdio", "unix", "vc"}

// vmTypes are the values of the type attribute, or of model for rng, that do
// not reach a host device. An element that is absent here takes any type.
var vmTypes = map[string][]string{
	"disk": {"file", "volume"}, "interface": {"bridge", "direct", "network", "user"},
	"serial": vmCharacterTypes, "parallel": vmCharacterTypes, "console": vmCharacterTypes, "channel": vmCharacterTypes,
	"redirdev": vmCharacterTypes,
}

func admitVMDomain(domain *domainElement, id, name string) error {
	if name != id && name != "nas-v2-"+id {
		return fmt.Errorf("VM domain name %q must be %q, so that it cannot name a virtual machine of another owner", name, id)
	}
	if kind := domain.attribute("type"); kind != "kvm" && kind != "qemu" {
		return errors.New("VM domain type must be kvm or qemu")
	}
	return admitVMElement(domain, "")
}

func admitVMElement(element *domainElement, parent string) error {
	name := element.tag.Name.Local
	switch {
	case parent == "domain" && slices.Contains([]string{"description", "metadata", "title"}, name) && element.tag.Name.Space == "":
		return nil // libvirt keeps this text and does not act on it
	case element.tag.Name.Space != "" || slices.Contains(vmForbidden, name):
		return fmt.Errorf("VM domain XML may not contain <%s>; declare storage and devices in V2", name)
	}
	kind := element.attribute("type")
	if types, limited := vmTypes[name]; limited && parent == "devices" && !slices.Contains(types, kind) {
		return fmt.Errorf("VM domain XML may not use <%s type=%q>", name, kind)
	}
	if name == "backend" && (parent == "rng" && element.attribute("model") != "random" && element.attribute("model") != "builtin" ||
		parent == "tpm" && kind != "emulator") {
		return fmt.Errorf("VM domain XML may not pass a host device to <%s>", parent)
	}
	values := []string{strings.TrimSpace(element.text.String())}
	for _, attribute := range element.tag.Attr {
		// QEMU reads a name such as "json:{...}" as a device description.
		if name == "source" && slices.Contains([]string{"dev", "dir", "file", "path"}, attribute.Name.Local) &&
			parent != "interface" && !strings.HasPrefix(attribute.Value, "/") {
			return fmt.Errorf("VM domain XML source %q is not an absolute path", attribute.Value)
		}
		if attribute.Name.Space != "xmlns" {
			values = append(values, attribute.Value)
		}
	}
	if name != "cmdline" {
		for _, value := range values {
			if err := admitVMPath(name, value); err != nil {
				return err
			}
		}
	}
	for _, child := range element.children {
		if err := admitVMElement(child, name); err != nil {
			return err
		}
	}
	return nil
}

func admitVMPath(element, value string) error {
	if !strings.HasPrefix(value, "/") {
		return nil
	}
	if claimrule.Path(value) != claimrule.PathOK {
		return fmt.Errorf("VM domain XML path %q is not a clean absolute path", value)
	}
	switch element {
	case "backend":
		if value == "/dev/random" || value == "/dev/urandom" {
			return nil
		}
	case "loader", "nvram":
		if claimrule.Beneath("/nix/store", value) || claimrule.Beneath("/run/libvirt/nix-ovmf", value) ||
			claimrule.Beneath("/var/lib/libvirt/qemu/nvram", value) {
			return nil
		}
	}
	if claimrule.Beneath("/var/lib/libvirt/images", value) {
		return nil
	}
	if err := appspec.CheckWorkloadPath(value); err != nil {
		return fmt.Errorf("VM domain XML: %w", err)
	}
	return nil
}
