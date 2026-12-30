package libvirt

import (
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/appspec"
	"github.com/TheDirepack/Nix-nas/go/internal/claimrule"
)

// forbiddenElements are elements that give a guest, or the author of its XML, the
// host: arbitrary QEMU arguments, programs, devices, directories and labels.
var forbiddenElements = []string{
	"bootloader", "bootloader_args", "commandline", "emulator", "filesystem", "hostdev", "init", "initarg",
	"script", "seclabel", "shmem", "smartcard",
}

var characterTypes = []string{"dbus", "null", "pty", "qemu-vdagent", "spiceport", "spicevmc", "stdio", "unix", "vc"}

// allowedTypes are the values of the type attribute, or of model for rng, that do
// not reach a host device. An element that is absent here takes any type.
var allowedTypes = map[string][]string{
	"disk": {"file", "volume"}, "interface": {"bridge", "direct", "network", "user"},
	"serial": characterTypes, "parallel": characterTypes, "console": characterTypes, "channel": characterTypes,
	"redirdev": characterTypes,
}

func admitDomain(domain *domainElement, id, name string) error {
	if name != id && name != "nas-v2-"+id {
		return fmt.Errorf("VM domain name %q must be %q, so that it cannot name a virtual machine of another owner", name, id)
	}
	if kind := domain.attribute("type"); kind != "kvm" && kind != "qemu" {
		return errors.New("VM domain type must be kvm or qemu")
	}
	return admitElement(domain, "", id)
}

func admitElement(element *domainElement, parent, id string) error {
	name := element.tag.Name.Local
	switch {
	case parent == "domain" && slices.Contains([]string{"description", "metadata", "title"}, name) && element.tag.Name.Space == "":
		return nil // libvirt keeps this text and does not act on it
	case element.tag.Name.Space != "" || slices.Contains(forbiddenElements, name):
		return fmt.Errorf("VM domain XML may not contain <%s>; declare storage and devices in V2", name)
	}
	kind := element.attribute("type")
	if types, limited := allowedTypes[name]; limited && parent == "devices" && !slices.Contains(types, kind) {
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
			if err := admitPath(name, id, value); err != nil {
				return err
			}
		}
	}
	for _, child := range element.children {
		if err := admitElement(child, name, id); err != nil {
			return err
		}
	}
	return nil
}

func admitPath(element, id, value string) error {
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
	images := filepath.Join("/var/lib/libvirt/images", id)
	if value != images && claimrule.Beneath(images, value) {
		resolved, err := appspec.ResolveExisting(value)
		if err != nil {
			return err
		}
		if resolved != images && claimrule.Beneath(images, resolved) {
			return nil
		}
	}
	if err := appspec.CheckWorkloadPath(id, value); err != nil {
		return fmt.Errorf("VM domain XML: %w", err)
	}
	return nil
}
