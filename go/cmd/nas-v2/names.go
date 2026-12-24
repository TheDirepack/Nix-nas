package main

import (
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/routerule"
)

// capabilityGroup admits application.<service>.<capability>. A service ID has
// no dot, so the group belongs to exactly one service.
func capabilityGroup(group string) bool {
	service, _, _ := strings.Cut(strings.TrimPrefix(group, "application."), ".")
	_, ok := routerule.OwnCapability(group, service)
	return ok
}
