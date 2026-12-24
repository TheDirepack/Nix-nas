// Package appmodel is the typed view of the compiled state of the applications that the adapters of the native tools share.
package appmodel

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/inputrule"
	"github.com/TheDirepack/Nix-nas/go/internal/routerule"
)

const ActivationRoot = "/run/nas-control/activate/"

func ActivationName(service, route string) (string, error) {
	if !routerule.ValidID(service) || !routerule.ValidID(route) {
		return "", errors.New("invalid activation service or route identifier")
	}
	name := service + "-" + route
	// Hash ambiguous pairs and paths beyond the Linux sockaddr_un limit.
	if strings.ContainsRune(service, '-') || strings.ContainsRune(route, '-') || len(ActivationRoot+name+".sock") > 107 {
		name = fmt.Sprintf("h_%x", sha256.Sum256([]byte(service+"\x00"+route)))
	}
	return name, nil
}

func ServiceOrTarget(unit string) bool { return inputrule.Unit(unit, ".service", ".target", ".target") }

func IsSessionTarget(unit string) bool {
	_, ok := inputrule.Generated(unit, "nas-v2-session-", ".target")
	return ok
}

func ReadinessUnit(id string) string { return "nas-v2-ready-" + id + ".service" }
