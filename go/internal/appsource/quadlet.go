package appsource

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"unicode/utf8"

	"github.com/TheDirepack/Nix-nas/go/internal/inputrule"
	"github.com/TheDirepack/Nix-nas/go/internal/rootedfs"
	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

func ReadQuadlet(appRoot, id, source string) (string, error) {
	if filepath.Ext(source) != ".container" {
		return "", errors.New("V2 quadlet runtime currently supports .container sources only")
	}
	absolute, err := syspath.NewAbs(source)
	if err != nil {
		return "", fmt.Errorf("Quadlet source must be an absolute safe path: %w", err)
	}
	resolved, err := filepath.EvalSymlinks(absolute.String())
	if err != nil {
		return "", fmt.Errorf("unable to read Quadlet source %s: %w", source, err)
	}
	serviceRoot := filepath.Join(appRoot, id)
	if root, rootErr := filepath.EvalSymlinks(serviceRoot); rootErr == nil &&
		(rootedfs.Beneath(serviceRoot, absolute.String()) || rootedfs.Beneath(root, absolute.String())) &&
		!rootedfs.Beneath(root, resolved) {
		return "", fmt.Errorf("Quadlet source %s escapes its managed app root", source)
	}
	file, err := os.OpenFile(resolved, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) // #nosec G304 G703 -- compiled source path, resolved and constrained above
	if err != nil {
		return "", fmt.Errorf("unable to read Quadlet source %s: %w", source, err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("Quadlet source %s must name a file", source)
	}
	raw, err := io.ReadAll(io.LimitReader(file, statefile.MaxBytes+1))
	if err != nil {
		return "", fmt.Errorf("unable to read Quadlet source %s: %w", source, err)
	}
	if len(raw) > statefile.MaxBytes || !utf8.Valid(raw) {
		return "", errors.New("Quadlet source must be bounded UTF-8")
	}
	return strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(string(raw)), nil
}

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

// QuadletImage returns the image that a source names, or nothing.
func QuadletImage(text string) (image string) {
	_, entries, _ := splitQuadletSource(text)
	for _, entry := range entries {
		if entry.section == "Container" && entry.key == "Image" {
			image = entry.value
		}
	}
	return image
}

func CheckQuadlet(text string, strict bool) error {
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
			colon, named := inputrule.NamedVolume(entry.value)
			if !named {
				return fmt.Errorf("Quadlet source volume %q is not a named volume; attach host paths as V2 storage", entry.value)
			}
			if _, options, _ := strings.Cut(entry.value[colon+1:], ":"); options != "" && options != "ro" && options != "rw" {
				return fmt.Errorf("Quadlet source volume option %q is not supported", options)
			}
		}
	}
	return nil
}
