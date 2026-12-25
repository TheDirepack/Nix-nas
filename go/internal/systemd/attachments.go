package systemd

import (
	"errors"
	"fmt"
	"strings"
	"unicode"

	"github.com/TheDirepack/Nix-nas/go/internal/inputrule"
	"github.com/TheDirepack/Nix-nas/go/internal/rootedfs"
	"github.com/TheDirepack/Nix-nas/go/internal/unittext"
)

type AttachmentInput struct {
	StorageResources map[string]struct{ Path string }
	Credentials      map[string]struct {
		Path     string
		Required *bool
	}
	Service struct {
		Sandbox     struct{ Mode string }
		Storage     []struct{ Resource, MountPath, Access string }
		Credentials []struct{ Credential, Use, MountPath string }
		Resources   struct {
			Accelerators []struct{ Mode, Device string }
		}
	}
}

// systemdBind quotes each path of a bind pair on its own: systemd does not
// split at a colon inside quotes.
func systemdBind(source, destination string) string {
	return unittext.Quote(source) + ":" + unittext.Quote(destination)
}

func (input AttachmentInput) protectedHome(destination, label string) error {
	if input.Service.Sandbox.Mode == "strict" {
		for _, root := range []string{"/home", "/root", "/run/user"} {
			if rootedfs.Beneath(root, destination) {
				return fmt.Errorf("%s %s conflicts with generated ProtectHome=yes sandboxing", label, destination)
			}
		}
	}
	return nil
}

func (input AttachmentInput) storageLines(lines []string) ([]string, error) {
	for _, attachment := range input.Service.Storage {
		resource, present := input.StorageResources[attachment.Resource]
		if !present {
			return nil, fmt.Errorf("storage resource %q is missing from effective state", attachment.Resource)
		}
		source, err := unittext.AttachmentPath(resource.Path, "storage resource path")
		if err != nil {
			return nil, err
		}
		destination, err := unittext.AttachmentPath(attachment.MountPath, "storage attachment mountPath")
		if err != nil {
			return nil, err
		}
		if err := input.protectedHome(destination, "storage mount"); err != nil {
			return nil, err
		}
		bind := systemdBind(source, destination)
		switch attachment.Access {
		case "read":
			lines = append(lines, "BindReadOnlyPaths="+bind)
		case "write":
			lines = append(lines, "BindPaths="+bind)
		default:
			return nil, fmt.Errorf("unsupported storage access mode %q", attachment.Access)
		}
	}
	return lines, nil
}

func (input AttachmentInput) credentialLines(lines []string) ([]string, error) {
	seenIDs, seenMounts := map[string]bool{}, map[string]bool{}
	for _, attachment := range input.Service.Credentials {
		id := attachment.Credential
		credential, present := input.Credentials[id]
		if !present {
			return nil, fmt.Errorf("credential %q is missing from effective state", id)
		}
		path, err := unittext.AttachmentPath(credential.Path, "credential path")
		if err != nil {
			return nil, err
		}
		optional := credential.Required != nil && !*credential.Required
		switch attachment.Use {
		case "environment-file":
			prefix := ""
			if optional {
				prefix = "-"
			}
			literal, err := unittext.Literal(path, "environment-file credential path")
			if err != nil {
				return nil, err
			}
			lines = append(lines, "EnvironmentFile="+prefix+literal)
		case "native-reference":
			if optional {
				return nil, fmt.Errorf("optional native-reference credential %q is not safely representable yet", id)
			}
			if !inputrule.FileName(id, 128) || seenIDs[id] {
				return nil, fmt.Errorf("invalid or duplicate native credential identifier %q", id)
			}
			seenIDs[id] = true
			literal, err := unittext.Literal(id+":"+path, "native credential id and path")
			if err != nil {
				return nil, err
			}
			lines = append(lines, "LoadCredential="+literal)
		case "file":
			mount, err := unittext.AttachmentPath(attachment.MountPath, "file credential mountPath")
			if err != nil {
				return nil, err
			}
			if err := input.protectedHome(mount, "credential mount"); err != nil {
				return nil, err
			}
			if seenMounts[mount] {
				return nil, fmt.Errorf("duplicate file credential mount target %q", mount)
			}
			seenMounts[mount] = true
			if optional {
				path = "-" + path
			}
			lines = append(lines, "BindReadOnlyPaths="+systemdBind(path, mount))
		default:
			return nil, fmt.Errorf("unsupported credential use %q", attachment.Use)
		}
	}
	return lines, nil
}

func (input AttachmentInput) acceleratorLines(lines []string) ([]string, error) {
	if len(input.Service.Resources.Accelerators) == 0 {
		return lines, nil
	}
	lines = append(lines, "DevicePolicy=closed")
	seen := map[string]bool{}
	for _, accelerator := range input.Service.Resources.Accelerators {
		if accelerator.Mode != "shared" {
			return nil, errors.New("systemd accelerator request was not resolved to shared device access")
		}
		if accelerator.Device == "" {
			return nil, errors.New("systemd accelerator request is missing a concrete device selector")
		}
		path, err := unittext.AttachmentPath(accelerator.Device, "accelerator device")
		if err != nil {
			return nil, err
		}
		if !rootedfs.Beneath("/dev", path) {
			return nil, errors.New("systemd accelerators must resolve to device nodes beneath /dev")
		}
		if strings.IndexFunc(path, func(ch rune) bool { return unicode.IsSpace(ch) || unicode.IsControl(ch) }) >= 0 {
			return nil, errors.New("systemd DeviceAllow cannot express a device path containing whitespace or control characters")
		}
		if !seen[path] {
			seen[path] = true
			// DeviceAllow takes the device and its permissions as separate arguments.
			lines = append(lines, "DeviceAllow="+unittext.Quote(path)+" rw")
		}
	}
	return lines, nil
}

// Requirements returns the [Unit] lines that keep the service from starting
// without a credential that it requires.
func (input AttachmentInput) Requirements() ([]string, error) {
	var lines []string
	for _, attachment := range input.Service.Credentials {
		credential := input.Credentials[attachment.Credential]
		if credential.Required != nil && !*credential.Required {
			continue
		}
		line, err := unittext.RequireCredential(credential.Path)
		if err != nil {
			return nil, err
		}
		lines = append(lines, line)
	}
	return lines, nil
}

func (input AttachmentInput) Lines() ([]string, error) {
	lines, err := input.storageLines([]string{})
	if err == nil {
		lines, err = input.credentialLines(lines)
	}
	if err == nil {
		lines, err = input.acceleratorLines(lines)
	}
	return lines, err
}
