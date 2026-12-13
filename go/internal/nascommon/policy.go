// Package nascommon holds the identity-policy, subprocess and authority
// helpers shared by the NAS control-plane commands. It ports
// services/nas_common.py.
//
// Application authorization is Managed Services V2-native: Authentik groups
// are named application.<service>.<capability>. The only non-application
// groups owned here are the base identity roles used by the appliance.
package nascommon

import (
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strconv"
	"unicode/utf8"
)

// @ mayInit
func envOr(name, fallback string) string {
	if value, ok := os.LookupEnv(name); ok {
		return value
	}
	return fallback
}

// @ mayInit
func envInt(name string, fallback, floor int) int {
	value := fallback
	if raw, ok := os.LookupEnv(name); ok {
		if parsed, err := strconv.Atoi(raw); err == nil {
			value = parsed
		}
	}
	return max(floor, value)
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

// Resource bounds for proxy group headers, overridable through the
// environment when the process starts. An unparsable value keeps the default.
var (
	// MaxGroupHeaderBytes bounds the raw header (NAS_MAX_GROUP_HEADER_BYTES, minimum 256).
	MaxGroupHeaderBytes = envInt("NAS_MAX_GROUP_HEADER_BYTES", 8192, 256)
	// MaxGroups bounds the number of groups (NAS_MAX_GROUPS, minimum 8).
	MaxGroups = envInt("NAS_MAX_GROUPS", 256, 8)
	// MaxGroupNameLength bounds one group name in characters (NAS_MAX_GROUP_NAME_LENGTH, minimum 16).
	MaxGroupNameLength = envInt("NAS_MAX_GROUP_NAME_LENGTH", 256, 16)
)

// DefaultCapability is the capability checked when a caller names none.
const DefaultCapability = "access"

var (
	applicationIDRE = regexp.MustCompile(`^[a-z][a-z0-9-]{0,63}$`)
	capabilityIDRE  = regexp.MustCompile(`^[a-z][a-z0-9.-]{0,127}$`)
)

// Stderr receives the diagnostics SplitGroups prints; tests replace it.
var Stderr io.Writer = os.Stderr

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

// SplitGroups parses a comma-separated proxy group header with explicit
// resource bounds. A rejected header yields an empty set and a diagnostic on
// Stderr.
func SplitGroups(raw string) GroupSet {
	for _, r := range raw {
		if r < 32 || r == 127 {
			fmt.Fprintln(Stderr, "nas-identity-policy: rejected group header containing control characters")
			return GroupSet{}
		}
	}
	if byteCount := len(raw); byteCount > MaxGroupHeaderBytes {
		fmt.Fprintf(Stderr, "nas-identity-policy: rejected oversized group header (%d bytes; limit %d)\n", byteCount, MaxGroupHeaderBytes)
		return GroupSet{}
	}
	var names []string
	start := 0
	for i := 0; i <= len(raw); i++ {
		if i == len(raw) || raw[i] == ',' {
			if name := PyStrip(raw[start:i]); name != "" {
				names = append(names, name)
			}
			start = i + 1
		}
	}
	if len(names) > MaxGroups {
		fmt.Fprintf(Stderr, "nas-identity-policy: rejected group header containing %d groups; limit %d\n", len(names), MaxGroups)
		return GroupSet{}
	}
	output := make(GroupSet, len(names))
	for _, name := range names {
		if utf8.RuneCountInString(name) > MaxGroupNameLength {
			fmt.Fprintf(Stderr, "nas-identity-policy: rejected group header containing a name longer than %d characters\n", MaxGroupNameLength)
			return GroupSet{}
		}
		output[name] = struct{}{}
	}
	return output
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
