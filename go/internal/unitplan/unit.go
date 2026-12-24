package unitplan

import (
	"fmt"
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
	if id, ok := inputrule.Generated(relative, "nas-v2-net-", ".network"); ok {
		return "nas-v2-" + id + ".service", nil
	}
	if id, ok := inputrule.Generated(relative, "nas-v2-snet-", ".network"); ok {
		return "nas-v2-session-" + id + ".target", nil
	}
	if !IsQuadlet(relative) || !strings.HasPrefix(relative, "nas-v2-") || !nativerule.SafeSystemdUnitToken(relative) {
		return "", fmt.Errorf("unsafe generated Quadlet target %q", relative)
	}
	suffix := filepath.Ext(relative)
	name := strings.TrimSuffix(relative, suffix)
	switch suffix {
	case ".network", ".pod", ".volume", ".image", ".build":
		name += "-" + suffix[1:]
	}
	return name + ".service", nil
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
