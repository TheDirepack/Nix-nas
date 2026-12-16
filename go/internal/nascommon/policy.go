// Package nascommon holds the identity-policy, subprocess and authority
// helpers shared by the NAS control-plane commands. It ports
// services/nas_common.py.
//
// Application authorization is Managed Services V2-native: Authentik groups
// are named application.<service>.<capability>. The only non-application
// groups owned here are the base identity roles used by the appliance.
package nascommon

import (
	"os"
	"regexp"
	"sort"
)

// @ mayInit
func envOr(name, fallback string) string {
	if value, ok := os.LookupEnv(name); ok {
		return value
	}
	return fallback
}

// Base identity roles. Each may be overridden through its NAS_IDENTITY_*_GROUP
// environment variable when the process starts.
var (
	// AdminGroup is the administrator role (NAS_IDENTITY_ADMIN_GROUP).
	AdminGroup = envOr("NAS_IDENTITY_ADMIN_GROUP", "nas_admin")
	// UserGroup is the ordinary user role (NAS_IDENTITY_USER_GROUP).
	UserGroup = envOr("NAS_IDENTITY_USER_GROUP", "nas_users")
	// GuestGroup is the guest role (NAS_IDENTITY_GUEST_GROUP).
	GuestGroup = envOr("NAS_IDENTITY_GUEST_GROUP", "nas_guests")
	// DisabledGroup marks a disabled account (NAS_IDENTITY_DISABLED_GROUP).
	DisabledGroup = envOr("NAS_IDENTITY_DISABLED_GROUP", "nas_disabled")
)

// DefaultCapability is the capability checked when a caller names none.
const DefaultCapability = "access"

var (
	applicationIDRE = regexp.MustCompile(`^[a-z][a-z0-9-]{0,63}$`)
	capabilityIDRE  = regexp.MustCompile(`^[a-z][a-z0-9.-]{0,127}$`)
)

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
	if !applicationIDRE.MatchString(serviceID) {
		return "", valueErrorf("Invalid V2 service id %s", Repr(serviceID))
	}
	if !capabilityIDRE.MatchString(capability) {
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
