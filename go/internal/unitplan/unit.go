package unitplan

import (
	"fmt"
	"github.com/TheDirepack/Nix-nas/go/internal/applyrule"
	"path/filepath"
	"strings"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/inputrule"
	"github.com/TheDirepack/Nix-nas/go/internal/nativerule"
	"github.com/TheDirepack/Nix-nas/go/internal/workloadrule"
)

func SafeUnit(unit string) bool {
	return IsUnit(unit) && len(unit) > len(filepath.Ext(unit)) && nativerule.SafeSystemdUnitToken(unit)
}

// protectedTarget is the one appliance unit the projection itself drops into.
const protectedTarget = "nas-protected-services.target"

// Ownable reports whether the reconciler may link, start or stop the
// unit: one V2 generated or a document adopted, never an appliance unit.
func Ownable(unit string) bool {
	return SafeUnit(unit) && workloadrule.Owned(unit)
}

type Link struct {
	Target string `json:"target"`
	Source string `json:"source"`
}

// AffectedUnit names the unit that a generated file changes.
func AffectedUnit(relative string, quadlet bool) (string, error) {
	if !quadlet {
		if Ownable(relative) {
			return relative, nil
		}
		unit, ok := inputrule.Between(relative, "", ".d/50-nas-v2.conf")
		if ok && inputrule.Unit(unit, ".service", ".timer", ".target") && (Ownable(unit) || unit == protectedTarget) {
			return unit, nil
		}
		return "", fmt.Errorf("unsafe generated systemd target %q", relative)
	}
	if id, ok := inputrule.Generated(relative, "nas-v2-", ".container"); ok {
		return "nas-v2-" + id + ".service", nil
	}
	for _, prefix := range []string{"nas-v2-net-", "nas-v2-ifc-", "nas-v2-own-"} {
		if id, ok := inputrule.Generated(relative, prefix, ".network"); ok {
			return "nas-v2-" + id + ".service", nil
		}
	}
	if id, ok := inputrule.Generated(relative, "nas-v2-snet-", ".network"); ok {
		return "nas-v2-session-" + id + ".target", nil
	}
	if !IsQuadlet(relative) || !strings.HasPrefix(relative, "nas-v2-") || !nativerule.SafeSystemdUnitToken(relative) {
		return "", fmt.Errorf("unsafe generated Quadlet target %q", relative)
	}
	return quadletUnit(relative), nil
}

// quadletUnit names the unit that the Quadlet generator writes for a source.
func quadletUnit(source string) string {
	suffix := filepath.Ext(source)
	name := strings.TrimSuffix(source, suffix)
	if suffix != ".container" && suffix != ".kube" {
		name += "-" + strings.TrimPrefix(suffix, ".")
	}
	return name + ".service"
}

const DefaultTimeout = 180 * time.Second

func IsUnit(name string) bool {
	switch filepath.Ext(name) {
	case ".service", ".timer", ".target", ".socket", ".path":
		return true
	default:
		return false
	}
}

func IsQuadlet(name string) bool {
	switch filepath.Ext(name) {
	case ".container", ".volume", ".network", ".pod", ".kube", ".image", ".build":
		return true
	default:
		return false
	}
}

// CheckDefinitions refuses two generated files that define one unit. systemd
// would use the first that it finds, for example a readiness gate in place of an
// application.
func CheckDefinitions(units, quadlets []string) error {
	var defined []string
	for _, name := range units {
		if !strings.Contains(name, "/") {
			defined = append(defined, name)
		}
	}
	for _, source := range quadlets {
		defined = append(defined, quadletUnit(source))
	}
	if i := applyrule.Repeated(defined); i >= 0 {
		return fmt.Errorf("two generated files define the unit %s; rename one of the applications", defined[i])
	}
	return nil
}
