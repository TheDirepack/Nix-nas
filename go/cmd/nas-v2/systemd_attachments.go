package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"unicode"

	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
	"github.com/TheDirepack/Nix-nas/go/internal/v2request"
)

var nativeCredentialID = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)

type systemdAttachmentInput struct {
	StorageResources map[string]struct{ Path string }
	Credentials      map[string]struct {
		Path     string
		Required *bool
	}
	Service struct {
		Runtime struct {
			Type     string
			Identity struct{ Mode string }
		}
		Sandbox     struct{ Mode string }
		Storage     []struct{ Resource, MountPath, Access string }
		Credentials []struct{ Credential, Use, MountPath string }
		Resources   struct {
			Accelerators []struct{ Mode, Device string }
		}
	}
}

func systemdAttachmentPath(value, field string) (string, error) {
	if !v2request.SafeDirectiveValue(value) {
		return "", errors.New("systemd attachment path contains a forbidden control character")
	}
	path, err := syspath.NewAbs(value)
	if err != nil {
		return "", fmt.Errorf("%s must be an absolute safe path", field)
	}
	if strings.ContainsRune(value, ':') {
		return "", fmt.Errorf("%s may not contain ':'", field)
	}
	return path.String(), nil
}

func systemdAttachmentQuote(line string) string {
	return `"` + strings.NewReplacer("%", "%%", `\`, `\\`, `"`, `\"`).Replace(line) + `"`
}

// systemdAttachmentLiteral escapes a value for a directive whose parser does
// not remove unit-file quotes. LoadCredential= and EnvironmentFile= are read
// verbatim, so the value must not contain whitespace or control characters and
// only specifier escaping is applied.
func systemdAttachmentLiteral(value, field string) (string, error) {
	if strings.IndexFunc(value, func(character rune) bool {
		return unicode.IsSpace(character) || unicode.IsControl(character)
	}) >= 0 {
		return "", fmt.Errorf("%s may not contain whitespace or control characters", field)
	}
	return strings.ReplaceAll(value, "%", "%%"), nil
}

func (input systemdAttachmentInput) dynamicIdentity() bool {
	return (input.Service.Runtime.Type == "exec" || input.Service.Runtime.Type == "python") &&
		input.Service.Runtime.Identity.Mode == "dynamic"
}

func (input systemdAttachmentInput) protectedHome(destination, label string) error {
	if input.Service.Sandbox.Mode == "strict" {
		for _, root := range []string{"/home", "/root", "/run/user"} {
			if beneathPath(root, destination) {
				return fmt.Errorf("%s %s conflicts with generated ProtectHome=yes sandboxing", label, destination)
			}
		}
	}
	return nil
}

func (input systemdAttachmentInput) storageLines(lines []string) ([]string, error) {
	for _, attachment := range input.Service.Storage {
		resource, present := input.StorageResources[attachment.Resource]
		if !present {
			return nil, fmt.Errorf("storage resource %q is missing from effective state", attachment.Resource)
		}
		source, err := systemdAttachmentPath(resource.Path, "storage resource path")
		if err != nil {
			return nil, err
		}
		destination, err := systemdAttachmentPath(attachment.MountPath, "storage attachment mountPath")
		if err != nil {
			return nil, err
		}
		if err := input.protectedHome(destination, "storage mount"); err != nil {
			return nil, err
		}
		bind := source
		if source != destination {
			bind += ":" + destination
		}
		switch attachment.Access {
		case "read":
			lines = append( /*@ perm(1/2), @*/ lines, "BindReadOnlyPaths="+systemdAttachmentQuote(bind))
		case "write":
			if input.dynamicIdentity() {
				return nil, errors.New("writable host storage requires runtime.identity.mode=existing; refusing DynamicUser writable bind")
			}
			lines = append( /*@ perm(1/2), @*/ lines, "BindPaths="+systemdAttachmentQuote(bind))
		default:
			return nil, fmt.Errorf("unsupported storage access mode %q", attachment.Access)
		}
	}
	return lines, nil
}

func (input systemdAttachmentInput) credentialLines(lines []string) ([]string, error) {
	seenIDs, seenMounts := map[string]bool{}, map[string]bool{}
	for _, attachment := range input.Service.Credentials {
		id := attachment.Credential
		credential, present := input.Credentials[id]
		if !present {
			return nil, fmt.Errorf("credential %q is missing from effective state", id)
		}
		path, err := systemdAttachmentPath(credential.Path, "credential path")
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
			literal, err := systemdAttachmentLiteral(path, "environment-file credential path")
			if err != nil {
				return nil, err
			}
			lines = append( /*@ perm(1/2), @*/ lines, "EnvironmentFile="+prefix+literal)
		case "native-reference":
			if optional {
				return nil, fmt.Errorf("optional native-reference credential %q is not safely representable yet", id)
			}
			if !nativeCredentialID.MatchString(id) || seenIDs[id] {
				return nil, fmt.Errorf("invalid or duplicate native credential identifier %q", id)
			}
			seenIDs[id] = true
			literal, err := systemdAttachmentLiteral(id+":"+path, "native credential id and path")
			if err != nil {
				return nil, err
			}
			lines = append( /*@ perm(1/2), @*/ lines, "LoadCredential="+literal)
		case "file":
			mount, err := systemdAttachmentPath(attachment.MountPath, "file credential mountPath")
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
			lines = append( /*@ perm(1/2), @*/ lines, "BindReadOnlyPaths="+systemdAttachmentQuote(path+":"+mount))
		default:
			return nil, fmt.Errorf("unsupported credential use %q", attachment.Use)
		}
	}
	return lines, nil
}

func (input systemdAttachmentInput) acceleratorLines(lines []string) ([]string, error) {
	if len(input.Service.Resources.Accelerators) == 0 {
		return lines, nil
	}
	if input.dynamicIdentity() {
		return nil, errors.New("generated host workloads with GPU access require runtime.identity.mode=existing")
	}
	lines = append( /*@ perm(1/2), @*/ lines, "DevicePolicy=closed")
	seen := map[string]bool{}
	for _, accelerator := range input.Service.Resources.Accelerators {
		if accelerator.Mode != "shared" {
			return nil, errors.New("systemd accelerator request was not resolved to shared device access")
		}
		if accelerator.Device == "" {
			return nil, errors.New("systemd accelerator request is missing a concrete device selector")
		}
		path, err := systemdAttachmentPath(accelerator.Device, "accelerator device")
		if err != nil {
			return nil, err
		}
		if !beneathPath("/dev", path) {
			return nil, errors.New("systemd accelerators must resolve to device nodes beneath /dev")
		}
		if strings.IndexFunc(path, func(ch rune) bool { return unicode.IsSpace(ch) || unicode.IsControl(ch) }) >= 0 {
			return nil, errors.New("systemd DeviceAllow cannot express a device path containing whitespace or control characters")
		}
		if !seen[path] {
			seen[path] = true
			// DeviceAllow takes the device and its permissions as separate arguments.
			lines = append( /*@ perm(1/2), @*/ lines, "DeviceAllow="+systemdAttachmentQuote(path)+" rw")
		}
	}
	return lines, nil
}

func (input systemdAttachmentInput) directives() ([]string, error) {
	lines, err := input.storageLines([]string{})
	if err == nil {
		lines, err = input.credentialLines(lines)
	}
	if err == nil {
		lines, err = input.acceleratorLines(lines)
	}
	return lines, err
}

func runSystemdAttachments(args []string, input io.Reader, stdout, stderr io.Writer) int {
	if len(args) != 0 {
		fmt.Fprintln(stderr, "systemd-attachments reads one descriptor from stdin")
		return 2
	}
	var state /*@@@*/ systemdAttachmentInput
	limited := &io.LimitedReader{R: input, N: (16 << 20) + 1}
	err := decodeDescriptor(limited, &state)
	if limited.N == 0 {
		err = errors.New("systemd attachment descriptor exceeds 16 MiB")
	}
	var lines []string
	if err == nil {
		lines, err = state.directives()
	}
	if err == nil {
		err = json.NewEncoder(stdout).Encode(lines)
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}
