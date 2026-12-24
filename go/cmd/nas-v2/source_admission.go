package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/appmodel"
	"github.com/TheDirepack/Nix-nas/go/internal/appsource"
	"github.com/TheDirepack/Nix-nas/go/internal/appspec"
	"github.com/TheDirepack/Nix-nas/go/internal/claimrule"
)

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
			if text, err = appsource.ReadQuadlet(appRoot, id, service.Runtime.Source); err == nil {
				err = appsource.CheckQuadlet(text, service.Sandbox.Mode == "strict")
			}
		case "python":
			var source appsource.Python
			if source, err = appsource.ReadPython(appRoot, id, service.Runtime.Source); err == nil {
				_, err = source.Containerfile(service.Runtime.Image, service.Runtime.PythonRuntime)
			}
		case "compose":
			_, err = appsource.ReadCompose(appRoot, id, service.Runtime.Source)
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
