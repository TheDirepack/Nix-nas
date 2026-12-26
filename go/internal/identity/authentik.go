package identity

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/identityplan"
	"github.com/TheDirepack/Nix-nas/go/internal/identityrule"
)

// Waits and retry budgets; tests shorten them.
var (
	defaultFlowWait    = 90 * time.Second
	bootstrapTokenWait = 5 * time.Minute
	bootstrapAttempts  = 4
)

const (
	embeddedOutpostManaged = "goauthentik.io/outposts/embedded"
	setupApplicationSlug   = identityplan.SetupSlug

	// AutomationRole is the Authentik role granted to the runtime service account.
	AutomationRole = identityplan.AutomationRole
	// #nosec G101 -- public Authentik token identifier.
	automationTokenIdentifier = identityplan.TokenIdentifier
)

// GroupsResult reports the base-role reconciliation.
type GroupsResult struct {
	CreatedGroups             []string `json:"createdGroups"`
	CorrectedSuperuserGroups  []string `json:"correctedSuperuserGroups"`
	BootstrappedAdministrator *string  `json:"bootstrappedAdministrator"`
	Note                      string   `json:"note"`
}

// BootstrapResult is the outcome of the bootstrap command.
type BootstrapResult struct {
	Groups  GroupsResult   `json:"groups"`
	Portal  LauncherResult `json:"portal"`
	Cockpit LauncherResult `json:"cockpit"`
	Setup   LauncherResult `json:"setup"`
}

// BootstrapIdentity converges bootstrap objects after Authentik's
// asynchronous blueprint startup.
func BootstrapIdentity(a Authentik, host PublicHost, authentikPath string) (BootstrapResult, error) {
	deadline := now().Add(bootstrapTokenWait)
	for attempt := 1; ; {
		result, err := bootstrapOnce(a, host, authentikPath)
		if err == nil {
			return result, nil
		}
		// The server answers before the worker of Authentik has created the
		// bootstrap token, by minutes on a slow machine.
		if status := HTTPStatus(err); (status == http.StatusUnauthorized || status == http.StatusForbidden) && now().Before(deadline) {
			sleep(time.Second)
			continue
		}
		if !IsSyncError(err) || attempt >= bootstrapAttempts {
			return BootstrapResult{}, err
		}
		attempt++
		diagnostic(fmt.Sprintf("nas-identity-sync: Authentik bootstrap reconciliation raced with startup; "+
			"retrying attempt %d/%d", attempt, bootstrapAttempts))
		sleep(retryDelay(attempt-1, ""))
	}
}

func bootstrapOnce(a Authentik, host PublicHost, authentikPath string) (BootstrapResult, error) {
	var result BootstrapResult
	var err error
	if result.Groups, err = EnsureGroups(a); err != nil {
		return BootstrapResult{}, err
	}
	if result.Portal, err = EnsurePortalProxy(a, host, authentikPath); err != nil {
		return BootstrapResult{}, err
	}
	if result.Cockpit, err = EnsureCockpitLauncher(a, host); err != nil {
		return BootstrapResult{}, err
	}
	if result.Setup, err = EnsureSetupLauncher(a, host); err != nil {
		return BootstrapResult{}, err
	}
	return result, nil
}

func findGroup(groups []GroupRecord, name GroupName) (GroupRecord, bool) {
	for _, group := range groups {
		if group.Name == name {
			return group, true
		}
	}
	return GroupRecord{}, false
}

// EnsureGroups creates or corrects the base identity roles and guarantees an
// explicit administrator member. Every request follows a read of the groups.
func EnsureGroups(a Authentik) (GroupsResult, error) {
	result := GroupsResult{CreatedGroups: []string{}, CorrectedSuperuserGroups: []string{},
		Note: RoleAdmin().String() + " is the only Authentik superuser group. It may contain " +
			"multiple fully trusted administrators; application capability assignments remain Authentik-owned."}
	roles := roleNames()
	for _, role := range Roles() {
		wantSuperuser := role == RoleAdmin()
		existing, err := a.Groups()
		if err != nil {
			return GroupsResult{}, err
		}
		current, found := findGroup(existing, role)
		switch {
		case !found:
			ap, refusal := newRead().ApproveGroup(role.String(), RoleAdmin().String(), "", roles, wantSuperuser, true)
			if refusal != identityplan.Approved {
				return GroupsResult{}, refused(refusal, role.String())
			}
			if err := a.CreateGroup(ap); err != nil {
				return GroupsResult{}, err
			}
			result.CreatedGroups = append(result.CreatedGroups, role.String())
		case current.Superuser != wantSuperuser:
			ap, refusal := newRead().ApproveGroup(role.String(), RoleAdmin().String(), current.PK.String(), roles, wantSuperuser, false)
			if refusal != identityplan.Approved {
				return GroupsResult{}, refused(refusal, role.String())
			}
			if err := a.SetGroupSuperuser(ap); err != nil {
				return GroupsResult{}, err
			}
			result.CorrectedSuperuserGroups = append(result.CorrectedSuperuserGroups, role.String())
		}
	}
	refreshed, err := a.Groups()
	if err != nil {
		return GroupsResult{}, err
	}
	admin, found := findGroup(refreshed, RoleAdmin())
	if !found {
		return GroupsResult{}, syncErr("Authentik group %s could not be loaded after bootstrap", RoleAdmin())
	}
	users, err := a.Users()
	if err != nil {
		return GroupsResult{}, err
	}
	administrators, err := EnabledAdministratorNames(users, refreshed)
	if err != nil {
		return GroupsResult{}, err
	}
	if len(administrators) > 0 {
		return result, nil
	}
	for _, user := range users {
		if user.Username != bootstrapAdministrator || !user.Active {
			continue
		}
		pk, err := user.DetailPK()
		if err != nil {
			return GroupsResult{}, syncErr("Authentik akadmin does not expose the numeric user ID required for group membership")
		}
		ap, refusal := newRead().ApproveBootstrapMember(admin.Name.String(), RoleAdmin().String(), admin.PK.String(),
			user.Username, strconv.FormatInt(pk, 10), len(administrators))
		if refusal != identityplan.Approved {
			return GroupsResult{}, refused(refusal, user.Username)
		}
		if err := a.AddGroupUser(ap); err != nil {
			return GroupsResult{}, err
		}
		name := bootstrapAdministrator
		result.BootstrappedAdministrator = &name
		return result, nil
	}
	return GroupsResult{}, syncErr("%s has no enabled members and the default akadmin account "+
		"could not be found. Add an enabled user explicitly to the group.", RoleAdmin())
}

func roleNames() []string {
	roles := Roles()
	names := make([]string, len(roles))
	for i, role := range roles {
		names[i] = role.String()
	}
	return names
}

// LoadModel reads users and groups from Authentik.
func LoadModel(a Authentik) (IdentityModel, error) {
	users, err := a.Users()
	if err != nil {
		return IdentityModel{}, err
	}
	groups, err := a.Groups()
	if err != nil {
		return IdentityModel{}, err
	}
	return BuildModel(users, groups)
}

type fixtureFile struct {
	Users  []json.RawMessage `json:"users"`
	Groups []json.RawMessage `json:"groups"`
}

// FixtureModel builds a model from a fixture file without touching services.
func FixtureModel(path string) (IdentityModel, error) {
	text, err := readBoundedText(path, 16<<20)
	if err != nil {
		return IdentityModel{}, err
	}
	var fixture fixtureFile
	if err := decodeStrict([]byte(text), &fixture); err != nil {
		return IdentityModel{}, syncErrFrom(err, "Fixture must contain an Authentik API object: %s", err)
	}
	return buildFixture(fixture)
}

func buildFixture(fixture fixtureFile) (IdentityModel, error) {
	users, err := decodeUserList(fixture.Users)
	if err != nil {
		return IdentityModel{}, err
	}
	groups := make([]GroupRecord, 0, len(fixture.Groups))
	for _, raw := range fixture.Groups {
		group, err := decodeGroup(raw)
		if err != nil {
			return IdentityModel{}, err
		}
		groups = append(groups, group)
	}
	return BuildModel(users, groups)
}

// RetireBootstrapResult names the retired bootstrap account and its replacement.
type RetireBootstrapResult struct {
	Retired  string `json:"retiredBootstrapAdministrator"`
	Verified string `json:"verifiedAdministrator"`
}

// RetireBootstrapAdministrator deletes akadmin once a distinct enabled
// explicit administrator is verified.
func RetireBootstrapAdministrator(a Authentik, administrator string) (RetireBootstrapResult, error) {
	replacementName, err := NewUsername(administrator)
	if err != nil {
		return RetireBootstrapResult{}, err
	}
	if identityrule.Reserved(administrator) {
		return RetireBootstrapResult{}, syncErr("%s is an internal account and cannot replace the bootstrap administrator", administrator)
	}
	users, err := a.Users()
	if err != nil {
		return RetireBootstrapResult{}, err
	}
	groups, err := a.Groups()
	if err != nil {
		return RetireBootstrapResult{}, err
	}
	administrators, err := EnabledAdministratorNames(users, groups)
	if err != nil {
		return RetireBootstrapResult{}, err
	}
	if _, ok := administrators[replacementName]; !ok {
		return RetireBootstrapResult{}, syncErr("Chosen administrator %q is not an enabled explicit member of %s",
			administrator, RoleAdmin())
	}
	for _, user := range users {
		if user.Username != bootstrapAdministrator {
			continue
		}
		pk, err := user.DetailPK()
		if err != nil {
			return RetireBootstrapResult{}, err
		}
		ap, refusal := newRead().ApproveRetireBootstrap(strconv.FormatInt(pk, 10), administrator, sortedUsernames(administrators))
		if refusal != identityplan.Approved {
			return RetireBootstrapResult{}, refused(refusal, bootstrapAdministrator)
		}
		if err := a.DeleteUser(ap); err != nil {
			return RetireBootstrapResult{}, err
		}
	}
	return RetireBootstrapResult{Retired: bootstrapAdministrator, Verified: administrator}, nil
}
