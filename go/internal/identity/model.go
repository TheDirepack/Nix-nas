package identity

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/identityrule"
	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
	"github.com/TheDirepack/Nix-nas/go/internal/syncthing"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

// ApplicationGroupPrefix starts every Authentik-owned application capability group.
const ApplicationGroupPrefix = "application."

func groupOf(name string) GroupName { return GroupName{s: name} }

// RoleAdmin and friends name the base identity roles (configurable through
// NAS_IDENTITY_*_GROUP when the process starts).
func RoleAdmin() GroupName    { return groupOf(nascommon.AdminGroup) }
func RoleUser() GroupName     { return groupOf(nascommon.UserGroup) }
func RoleGuest() GroupName    { return groupOf(nascommon.GuestGroup) }
func RoleDisabled() GroupName { return groupOf(nascommon.DisabledGroup) }

// Roles returns the four base identity roles in a stable order.
func Roles() []GroupName {
	return []GroupName{RoleAdmin(), RoleUser(), RoleGuest(), RoleDisabled()}
}

func isRole(g GroupName) bool { return slices.Contains(Roles(), g) }

// ModelUser is one safe Authentik account in the identity model.
type ModelUser struct {
	UID         Username
	Email       string
	DisplayName string
	Groups      GroupSet
	Attrs       Attributes
}

func (u ModelUser) hasRole(g GroupName) bool { return u.Groups.Has(g) }

// Enabled reports whether the account lacks the disabled marker.
func (u ModelUser) Enabled() bool { return !u.Groups.Has(RoleDisabled()) }

func nascommonGroups(set GroupSet) nascommon.GroupSet {
	out := make(nascommon.GroupSet, len(set))
	for g := range set {
		out[g.s] = struct{}{}
	}
	return out
}

// PersonalSync reports whether the account holds the Syncthing capability.
// Authority that exists but cannot be read is an error, never an empty grant,
// because an empty desired set deletes managed objects.
func (u ModelUser) PersonalSync() (bool, error) {
	resolved, err := nascommon.ResolveV2ServiceCapability(
		"NAS_V2_SYNCTHING_SERVICE", "NAS_V2_SYNCTHING_CAPABILITY", "syncthing", "access")
	if err != nil || resolved == nil {
		return false, err
	}
	return nascommon.ApplicationCapabilityAllowed(nascommonGroups(u.Groups), resolved.Service, resolved.Capability, true)
}

// IdentityModel is the validated view of Authentik users and groups.
type IdentityModel struct {
	Users          []ModelUser
	Groups         []GroupName
	Administrators []Username
	// Rejected lists enabled-looking accounts whose username cannot be a
	// managed folder ID; they never count as administrators.
	Rejected []string
	// RejectedGroups lists groups whose name could pass for another group in a
	// group header; membership in them is ignored.
	RejectedGroups []string
}

func lookupGroups(user UserRecord, byPK map[string]GroupName) GroupSet {
	groups := GroupSet{}
	for _, name := range user.GroupNames {
		groups[name] = struct{}{}
	}
	for _, pk := range user.GroupPKs {
		if name, ok := byPK[pk.String()]; ok {
			groups[name] = struct{}{}
		}
	}
	return groups
}

// groupNames maps the key of every accepted group to its name.
func groupNames(groups []GroupRecord) map[string]GroupName {
	out := make(map[string]GroupName, len(groups))
	for _, group := range groups {
		if group.Rejected == "" {
			out[group.PK.String()] = group.Name
		}
	}
	return out
}

// memberships maps each user key to its groups, by user-side or group-side
// membership. A group entry that names another account than its key is refused
// rather than guessed at, and so is a user key or name listed twice.
func memberships(users []UserRecord, groups []GroupRecord) (map[string]GroupSet, error) {
	byPK := groupNames(groups)
	out := make(map[string]GroupSet, len(users))
	names := make(map[string]string, len(users))
	seen := make(map[string]struct{}, len(users))
	for _, user := range users {
		_, dupPK := out[user.PK.String()]
		if _, dupName := seen[user.Username]; dupPK || dupName {
			return nil, syncErr("Authentik listed the account %q twice", user.Username)
		}
		out[user.PK.String()], names[user.PK.String()] = lookupGroups(user, byPK), user.Username
		seen[user.Username] = struct{}{}
	}
	for _, group := range groups {
		if group.Rejected != "" {
			continue
		}
		for _, member := range group.Members {
			held, known := out[member.PK.String()]
			if !known {
				continue
			}
			if member.Username != "" && member.Username != names[member.PK.String()] {
				return nil, syncErr("Authentik group %s names a member that does not match its key", group.Name)
			}
			held[group.Name] = struct{}{}
		}
	}
	return out, nil
}

func orText(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}

// BuildModel validates Authentik users and groups and derives the identity
// model. At least one enabled, safe administrator is required.
func BuildModel(users []UserRecord, groups []GroupRecord) (IdentityModel, error) {
	held, err := memberships(users, groups)
	if err != nil {
		return IdentityModel{}, err
	}
	model := IdentityModel{Rejected: []string{}, RejectedGroups: []string{}}
	for _, record := range users {
		uid, err := NewUsername(record.Username)
		if err != nil {
			model.Rejected = append(model.Rejected, record.Username)
			continue
		}
		if !record.Active {
			continue
		}
		user := ModelUser{UID: uid, Email: orText(record.Email, uid.s+"@invalid.local"),
			DisplayName: orText(record.Name, uid.s), Groups: held[record.PK.String()], Attrs: record.Attributes}
		if user.Enabled() {
			model.Users = append(model.Users, user)
			if user.hasRole(RoleAdmin()) {
				model.Administrators = append(model.Administrators, uid)
			}
		}
	}
	for _, group := range groups {
		if group.Rejected != "" {
			model.RejectedGroups = append(model.RejectedGroups, group.Rejected)
		} else {
			model.Groups = append(model.Groups, group.Name)
		}
	}
	if len(model.Administrators) == 0 {
		return IdentityModel{}, syncErr("No enabled members of %[1]s were found. Authentik superuser status "+
			"alone is not sufficient: add at least one enabled user, normally akadmin, "+
			"explicitly to the %[1]s group.", RoleAdmin())
	}
	sort.Slice(model.Users, func(i, j int) bool { return model.Users[i].UID.s < model.Users[j].UID.s })
	sort.Slice(model.Administrators, func(i, j int) bool { return model.Administrators[i].s < model.Administrators[j].s })
	sort.Slice(model.Groups, func(i, j int) bool { return model.Groups[i].s < model.Groups[j].s })
	sort.Strings(model.Rejected)
	sort.Strings(model.RejectedGroups)
	return model, nil
}

// UserCapability is one Authentik-owned capability assignment.
type UserCapability struct {
	Allowed bool   `json:"allowed"`
	Source  string `json:"source"`
}

// UserCapabilities is the capability report row of one user.
type UserCapabilities struct {
	ID                              string                    `json:"id"`
	DisplayName                     string                    `json:"displayName"`
	Email                           string                    `json:"email"`
	Administrator                   bool                      `json:"administrator"`
	AdministratorBypass             bool                      `json:"administratorBypass"`
	Groups                          []string                  `json:"groups"`
	Capabilities                    map[string]UserCapability `json:"capabilities"`
	AssignedApplicationCapabilities []string                  `json:"assignedApplicationCapabilities"`
}

// CapabilityReport lists the Authentik-owned V2 application assignments.
type CapabilityReport struct {
	IdentityProvider string             `json:"identityProvider"`
	CapabilityModel  string             `json:"capabilityModel"`
	ManagementURL    string             `json:"managementUrl"`
	Users            []UserCapabilities `json:"users"`
}

// CapabilityStatus reports assignments without re-evaluating policy.
func CapabilityStatus(model IdentityModel, authentikPath string) CapabilityReport {
	report := CapabilityReport{IdentityProvider: "Authentik", CapabilityModel: "managed-services-v2",
		ManagementURL: authentikPath + "/if/user/", Users: []UserCapabilities{}}
	for _, user := range model.Users {
		assigned := []string{}
		capabilities := map[string]UserCapability{}
		for _, group := range user.Groups.Sorted() {
			if strings.HasPrefix(group.s, ApplicationGroupPrefix) {
				assigned = append(assigned, group.s)
				capabilities[group.s] = UserCapability{Allowed: true, Source: "authentik-assignment"}
			}
		}
		admin := user.hasRole(RoleAdmin())
		report.Users = append(report.Users, UserCapabilities{
			ID: user.UID.s, DisplayName: user.DisplayName, Email: user.Email,
			Administrator: admin, AdministratorBypass: admin, Groups: user.Groups.Strings(),
			Capabilities: capabilities, AssignedApplicationCapabilities: assigned,
		})
	}
	return report
}

// StatusReport summarizes the identity model.
type StatusReport struct {
	IdentityProvider string        `json:"identityProvider"`
	ShareAuthority   string        `json:"shareAuthority"`
	CapabilityModel  string        `json:"capabilityModel"`
	Users            []string      `json:"users"`
	Groups           []string      `json:"groups"`
	Administrators   []string      `json:"administrators"`
	SyncthingUsers   []string      `json:"syncthingUsers"`
	RejectedUsers    []string      `json:"rejectedUsers"`
	RejectedGroups   []string      `json:"rejectedGroups"`
	SkippedSyncthing []SkippedSync `json:"skippedSyncthing"`
}

// ModelStatus summarizes model.
func ModelStatus(model IdentityModel) (StatusReport, error) {
	claims, skipped, err := syncthingClaims(model)
	if err != nil {
		return StatusReport{}, err
	}
	report := StatusReport{IdentityProvider: "Authentik", ShareAuthority: "CopyParty", CapabilityModel: "managed-services-v2",
		Users: []string{}, Groups: []string{}, Administrators: []string{}, SyncthingUsers: []string{},
		RejectedUsers: append([]string{}, model.Rejected...), RejectedGroups: append([]string{}, model.RejectedGroups...),
		SkippedSyncthing: skipped}
	for _, user := range model.Users {
		report.Users = append(report.Users, user.UID.s)
	}
	for _, claim := range claims {
		report.SyncthingUsers = append(report.SyncthingUsers, claim.user.UID.s)
	}
	for _, group := range model.Groups {
		report.Groups = append(report.Groups, group.s)
	}
	for _, admin := range model.Administrators {
		report.Administrators = append(report.Administrators, admin.s)
	}
	return report, nil
}

// userDeviceValues returns the Syncthing device attribute values of user: an
// array attribute contributes its elements, any other value is one element.
func userDeviceValues(user ModelUser) ([]any, error) {
	raw, ok := user.Attrs["nasSyncthingDevices"]
	if !ok {
		raw, ok = user.Attrs["nasSyncthingDevice"]
	}
	if !ok {
		return nil, nil
	}
	var value any
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(&value); err != nil {
		return nil, syncErrFrom(err, "Invalid Syncthing device attribute for %s", user.UID)
	}
	if list, ok := value.([]any); ok {
		return list, nil
	}
	return []any{value}, nil
}

// SyncthingDevice is the narrow device object the appliance manages.
type SyncthingDevice struct {
	DeviceID          DeviceID `json:"deviceID"`
	Name              string   `json:"name"`
	Addresses         []string `json:"addresses"`
	AutoAcceptFolders bool     `json:"autoAcceptFolders"`
	NumConnections    int      `json:"numConnections"`
}

// FolderDevice references a device shared into a folder.
type FolderDevice struct {
	DeviceID DeviceID `json:"deviceID"`
}

// Versioning is the folder versioning policy.
type Versioning struct {
	Type   string            `json:"type"`
	Params map[string]string `json:"params"`
}

// SyncthingFolder is the receive-only backup folder of one user.
type SyncthingFolder struct {
	ID                    FolderID       `json:"id"`
	Label                 string         `json:"label"`
	Path                  string         `json:"path"`
	Type                  string         `json:"type"`
	Devices               []FolderDevice `json:"devices"`
	IgnorePerms           bool           `json:"ignorePerms"`
	FSWatcherEnabled      bool           `json:"fsWatcherEnabled"`
	RescanIntervalS       int            `json:"rescanIntervalS"`
	PullerMaxPendingKiB   int            `json:"pullerMaxPendingKiB"`
	ScanProgressIntervalS int            `json:"scanProgressIntervalS"`
	Versioning            Versioning     `json:"versioning"`
}

// DesiredSet is the complete managed Syncthing configuration.
type DesiredSet struct {
	Folders map[FolderID]SyncthingFolder `json:"folders"`
	Devices map[DeviceID]SyncthingDevice `json:"devices"`
}

func newDesiredSet() DesiredSet {
	return DesiredSet{Folders: map[FolderID]SyncthingFolder{}, Devices: map[DeviceID]SyncthingDevice{}}
}

func personalShare(shareRoot syspath.Abs, user Username) (syspath.Abs, error) {
	name, err := syspath.NewName(user.s)
	if err != nil {
		return syspath.Abs{}, err
	}
	return shareRoot.Join(syspath.MustName("users")).Join(name), nil
}

// personalFolder is the receive folder inside the personal share of user.
func personalFolder(shareRoot syspath.Abs, user Username) (syspath.Abs, error) {
	share, err := personalShare(shareRoot, user)
	if err != nil {
		return syspath.Abs{}, err
	}
	return share.Join(syspath.MustName("syncthing")), nil
}

// SkippedSync is one part of a user's Syncthing settings that was not applied.
type SkippedSync struct {
	User   string `json:"user"`
	Reason string `json:"reason"`
}

// syncClaim is the valid Syncthing request of one entitled user.
type syncClaim struct {
	user    ModelUser
	devices []SyncthingDevice
}

// syncthingClaims collects the devices each entitled user asks for. A user
// whose settings are invalid is reported and gets nothing, so that one user
// cannot hold up the others.
func syncthingClaims(model IdentityModel) ([]syncClaim, []SkippedSync, error) {
	var claims []syncClaim
	skipped := []SkippedSync{}
	for _, user := range model.Users {
		allowed, err := user.PersonalSync()
		if err != nil {
			return nil, nil, err
		}
		if !allowed {
			continue
		}
		devices, err := claimedDevices(user)
		if err != nil {
			skipped = append(skipped, SkippedSync{User: user.UID.s, Reason: err.Error()})
		} else if len(devices) > 0 {
			claims = append(claims, syncClaim{user: user, devices: devices})
		}
	}
	return claims, skipped, nil
}

func claimedDevices(user ModelUser) ([]SyncthingDevice, error) {
	values, err := userDeviceValues(user)
	if err != nil {
		return nil, err
	}
	normalized, err := syncthing.NormalizeDevices(values)
	if err != nil {
		return nil, err
	}
	devices := make([]SyncthingDevice, 0, len(normalized))
	for _, raw := range normalized {
		id, err := NewDeviceID(raw.DeviceID)
		if err != nil {
			return nil, err
		}
		devices = append(devices, SyncthingDevice{DeviceID: id, Name: raw.Name, Addresses: raw.Addresses,
			AutoAcceptFolders: raw.AutoAcceptFolders, NumConnections: 1})
	}
	return devices, nil
}

// deviceUse is what Syncthing currently does with a device.
type deviceUse struct {
	// holder is the only user whose managed folder is shared with the device.
	holder string
	// foreign marks a device that the appliance did not create.
	foreign bool
}

// desiredSyncthing derives the managed folders and devices from the claims and
// reports every claim on a device that another user or an administrator has.
func desiredSyncthing(claims []syncClaim, uses map[DeviceID]deviceUse, shareRoot syspath.Abs) (DesiredSet, []SkippedSync, error) {
	claimants := map[DeviceID][]string{}
	for _, claim := range claims {
		for _, device := range claim.devices {
			claimants[device.DeviceID] = append(claimants[device.DeviceID], claim.user.UID.s)
		}
	}
	desired, skipped := newDesiredSet(), []SkippedSync{}
	for _, claim := range claims {
		name := claim.user.UID
		refs := make([]FolderDevice, 0, len(claim.devices))
		for _, device := range claim.devices {
			id := device.DeviceID
			owner, ok := identityrule.DeviceOwner(claimants[id], uses[id].holder, uses[id].foreign)
			if !ok || owner != name.s {
				skipped = append(skipped, SkippedSync{User: name.s, Reason: fmt.Sprintf("device %s is already in use", id)})
				continue
			}
			desired.Devices[id] = device
			refs = append(refs, FolderDevice{DeviceID: id})
		}
		if len(refs) == 0 {
			continue
		}
		path, err := personalFolder(shareRoot, name)
		if err != nil {
			return DesiredSet{}, nil, err
		}
		folderID := FolderIDFor(name)
		desired.Folders[folderID] = SyncthingFolder{
			ID: folderID, Label: claim.user.DisplayName + " Backup",
			Path: path.String(), Type: "receiveonly",
			Devices: refs, IgnorePerms: true, FSWatcherEnabled: true, RescanIntervalS: 3600,
			PullerMaxPendingKiB: 16384, ScanProgressIntervalS: -1,
			Versioning: Versioning{Type: "staggered", Params: map[string]string{"cleanInterval": "3600", "maxAge": "31536000"}},
		}
	}
	return desired, skipped, nil
}

// EnabledAdministratorNames returns the enabled, safe usernames that are
// explicit members of the administrator group and not marked disabled.
func EnabledAdministratorNames(users []UserRecord, groups []GroupRecord) (map[Username]struct{}, error) {
	held, err := memberships(users, groups)
	if err != nil {
		return nil, err
	}
	result := map[Username]struct{}{}
	for _, user := range users {
		uid, err := NewUsername(user.Username)
		if err == nil && user.Active && held[user.PK.String()].Has(RoleAdmin()) && !held[user.PK.String()].Has(RoleDisabled()) {
			result[uid] = struct{}{}
		}
	}
	return result, nil
}
