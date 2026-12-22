package main

import (
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/inputrule"
	"github.com/TheDirepack/Nix-nas/go/internal/routerule"
)

func serviceOrTarget(unit string) bool { return inputrule.Unit(unit, ".service", ".target", ".target") }

func firewallZone(name string) bool {
	return inputrule.Word(name, inputrule.AlnumUnder, inputrule.ZoneBytes, 17)
}

func isSessionTarget(unit string) bool {
	_, ok := inputrule.Generated(unit, "nas-v2-session-", ".target")
	return ok
}

func validSnapshotName(name string) bool {
	tag, ok := inputrule.Between(name, "nas-v2-restic-", "")
	return ok && inputrule.Word(tag, inputrule.NameBytes, inputrule.NameBytes, 255)
}

// capabilityGroup admits application.<service>.<capability>. A service ID has
// no dot, so the group belongs to exactly one service.
func capabilityGroup(group string) bool {
	service, _, _ := strings.Cut(strings.TrimPrefix(group, "application."), ".")
	_, ok := routerule.OwnCapability(group, service)
	return ok
}
