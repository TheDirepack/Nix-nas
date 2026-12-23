// Package nascommon holds the identity-policy, subprocess and authority
// helpers shared by the NAS control-plane commands.
//
// Application authorization is Managed Services V2-native: Authentik groups
// are named application.<service>.<capability>. The only non-application
// groups owned here are the base identity roles used by the appliance.
package nascommon

import (
	"os"
	"sort"

	"github.com/TheDirepack/Nix-nas/go/internal/routerule"
)

// @ mayInit
func envOr(name, fallback string) string {
	if value, ok := os.LookupEnv(name); ok {
		return value
	}
	return fallback
}

// Base identity roles. Caddy, CopyParty and the unlock API know the same names.
const (
	AdminGroup = "nas_admin"
	UserGroup  = "nas_users"
	GuestGroup = "nas_guests"
	// DisabledGroup marks a disabled account.
	DisabledGroup = "nas_disabled"
)

// DefaultCapability is the capability checked when a caller names none.
const DefaultCapability = "access"

// GroupSet is an unordered set of group names.
type GroupSet map[string]struct{}

// NewGroupSet builds a set from names.
func NewGroupSet(names ...string) GroupSet {
	members := make(GroupSet, len(names))
	for _, name := range names {
		members[name] = struct{}{}
	}
	return members
}

// Has reports membership.
func (g GroupSet) Has(name string) bool { _, ok := g[name]; return ok }

// Sorted returns the members in ascending order.
func (g GroupSet) Sorted() []string {
	names := make([]string, 0, len(g))
	for name := range g {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// ReservedGroups returns the four base identity roles.
func ReservedGroups() GroupSet {
	return NewGroupSet(AdminGroup, UserGroup, GuestGroup, DisabledGroup)
}

// AccountEnabled reports whether the groups lack the disabled marker.
func AccountEnabled(groups GroupSet) bool { return !groups.Has(DisabledGroup) }

// ApplicationCapabilityGroup returns the canonical group
// application.<service>.<capability> and rejects malformed identifiers with a
// *ValueError.
func ApplicationCapabilityGroup(serviceID, capability string) (string, error) {
	if !routerule.ValidID(serviceID) {
		return "", valueErrorf("Invalid V2 service id %s", Repr(serviceID))
	}
	if !routerule.ValidID(capability) {
		return "", valueErrorf("Invalid V2 capability id %s", Repr(capability))
	}
	return "application." + serviceID + "." + capability, nil
}

// ApplicationCapabilityAllowed reports whether groups grant the capability.
// Disabled accounts are always denied; an administrator is allowed without
// identifier validation when administratorBypass is set.
func ApplicationCapabilityAllowed(groups GroupSet, serviceID, capability string, administratorBypass bool) (bool, error) {
	if !AccountEnabled(groups) {
		return false, nil
	}
	if administratorBypass && groups.Has(AdminGroup) {
		return true, nil
	}
	group, err := ApplicationCapabilityGroup(serviceID, capability)
	if err != nil {
		return false, err
	}
	return groups.Has(group), nil
}
