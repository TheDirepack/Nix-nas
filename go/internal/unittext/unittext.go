// Package unittext writes the values, paths and sections of systemd units and Quadlet files.
package unittext

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode"

	"github.com/TheDirepack/Nix-nas/go/internal/appmodel"
	"github.com/TheDirepack/Nix-nas/go/internal/nativerule"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

func QuoteExec(value string) string {
	// Exec directives expand dollars even inside quotes.
	return string(nativerule.QuoteUnit(value, true))
}

func Quadlet(unit, container, service []string) string {
	var lines []string
	for _, section := range []struct {
		name   string
		values []string
	}{
		{"Unit", unit}, {"Container", container}, {"Service", service},
	} {
		if len(section.values) != 0 {
			lines = append(lines, "["+section.name+"]")
			lines = append(lines, section.values...)
			lines = append(lines, "")
		}
	}
	return strings.Join(lines, "\n")
}

func AttachmentPath(value, field string) (string, error) {
	if !nativerule.SafeDirectiveValue(value) {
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

func Quote(line string) string {
	return string(nativerule.QuoteUnit(line, false))
}

// Literal escapes a value for a directive whose parser does
// not remove unit-file quotes. LoadCredential= and EnvironmentFile= are read
// verbatim, so the value must not contain whitespace or control characters and
// only specifier escaping is applied.
func Literal(value, field string) (string, error) {
	if strings.IndexFunc(value, func(character rune) bool {
		return unicode.IsSpace(character) || unicode.IsControl(character)
	}) >= 0 {
		return "", fmt.Errorf("%s may not contain whitespace or control characters", field)
	}
	return strings.ReplaceAll(value, "%", "%%"), nil
}

// RequireCredential refuses the start of a unit whose credential file is missing
// or empty. A condition would report such a start as a success.
func RequireCredential(path string) (string, error) {
	literal, err := Literal(path, "credential path")
	return "AssertFileNotEmpty=" + literal, err
}

func Description(value, label string) (string, error) {
	if !nativerule.SafeDirectiveValue(value) {
		return "", fmt.Errorf("%s contains a forbidden control character", label)
	}
	return strings.ReplaceAll(value, "%", "%%"), nil
}

func Executable(value, label string) (string, error) {
	path, err := syspath.NewAbs(value)
	if err != nil {
		return "", fmt.Errorf("%s must be an absolute safe path", label)
	}
	return path.String(), nil
}

func ResourceLines(resources appmodel.Resources) []string {
	var lines []string
	if resources.CPUQuotaPercent != nil {
		lines = append(lines, "CPUQuota="+strconv.FormatFloat(*resources.CPUQuotaPercent, 'f', -1, 64)+"%")
	}
	if resources.MemoryHighBytes.String() != "" {
		lines = append(lines, "MemoryHigh="+resources.MemoryHighBytes.String())
	}
	if resources.MemoryMaxBytes.String() != "" {
		lines = append(lines, "MemoryMax="+resources.MemoryMaxBytes.String())
	}
	if resources.PidsMax.String() != "" {
		lines = append(lines, "TasksMax="+resources.PidsMax.String())
	}
	return lines
}

func Unit(unit, service []string) []byte {
	var out []string
	if len(unit) != 0 {
		out = append(out, "[Unit]")
		out = append(out, unit...)
	}
	if len(service) != 0 {
		if len(out) != 0 {
			out = append(out, "")
		}
		out = append(out, "[Service]")
		out = append(out, service...)
	}
	return []byte(strings.Join(out, "\n") + "\n")
}

// ProtectedLines bind a generated unit to the protected target. Generated
// workload owners, their managed timers, activation sockets and Compose
// runtime units are protected services: they stop with the protected target when
// secrets are swapped and are skipped while locked. A trigger outside the target
// could otherwise start its workload, and the workload's dependencies, after a
// transaction's member stops completed. The target-wanted reconcile restores the
// expected ones after activation.
var ProtectedLines = []string{
	"PartOf=nas-protected-services.target",
	"ConditionPathExists=/run/nas-secrets/ready",
}
