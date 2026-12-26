package identity

import (
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/identityrule"
)

var testHost = must(NewPublicHost("nas.local"))

func baseRoleGroups(f *fakeAK) {
	for _, role := range Roles() {
		f.groups = append(f.groups, GroupRecord{PK: spk(role.String()), Name: role, Superuser: role == RoleAdmin()})
	}
}

func addUser(f *fakeAK, n int64, name string, active bool, groups ...string) {
	var gp []PK
	for _, g := range groups {
		gp = append(gp, spk(g))
	}
	f.users = append(f.users, UserRecord{PK: pk(n), Username: name, Name: name, Email: name + "@example.test",
		Active: active, GroupPKs: gp, Attributes: Attributes{}})
}

func TestRetireBootstrapAdministratorRequiresAVerifiedReplacementThenDeletesAkadmin(t *testing.T) {
	f := newFakeAK(t)
	baseRoleGroups(f)
	addUser(f, 1, "akadmin", true, "nas_admin")
	addUser(f, 2, "nasadmin", true, "nas_admin")
	result, err := RetireBootstrapAdministrator(f, "nasadmin")
	noError(t, err)
	if result.Retired != "akadmin" || result.Verified != "nasadmin" {
		t.Fatalf("result = %+v", result)
	}
	if !reflect.DeepEqual(f.mutations(), []string{"DeleteUser 1"}) {
		t.Fatalf("mutations = %v", f.mutations())
	}

	f = newFakeAK(t)
	baseRoleGroups(f)
	addUser(f, 2, "nasadmin", true, "nas_admin")
	_, err = RetireBootstrapAdministrator(f, "nasadmin")
	noError(t, err)
	if len(f.mutations()) != 0 {
		t.Fatalf("mutations = %v", f.mutations())
	}
}

func TestBootstrapCannotBeItsOwnReplacementOrUnsafe(t *testing.T) {
	f := newFakeAK(t)
	for name, want := range map[string]string{"akadmin": "cannot replace", "nas-automation": "cannot replace", "../bad": "not safe", "": "not safe"} {
		_, err := RetireBootstrapAdministrator(f, name)
		wantError(t, err, want)
	}
	if len(f.calls) != 0 {
		t.Fatalf("calls = %v", f.calls)
	}
}

func TestBootstrapRetirementRequiresADistinctEnabledExplicitAdministrator(t *testing.T) {
	for name, build := range map[string]func(*fakeAK){
		"disabled":     func(f *fakeAK) { addUser(f, 2, "replacement", false, "nas_admin") },
		"not a member": func(f *fakeAK) { addUser(f, 2, "replacement", true) },
		"missing":      func(f *fakeAK) {},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeAK(t)
			baseRoleGroups(f)
			addUser(f, 1, "akadmin", true, "nas_admin")
			build(f)
			_, err := RetireBootstrapAdministrator(f, "replacement")
			wantError(t, err, "enabled explicit member")
			if len(f.mutations()) != 0 {
				t.Fatalf("mutations = %v", f.mutations())
			}
		})
	}
}

func TestEnsureGroupsReconcilesOnlyBaseIdentityRoles(t *testing.T) {
	f := newFakeAK(t)
	baseRoleGroups(f)
	addUser(f, 1, "admin", true, "nas_admin")
	result, err := EnsureGroups(f)
	noError(t, err)
	wantJSON(t, result.CreatedGroups, `[]`)
	wantJSON(t, result.CorrectedSuperuserGroups, `[]`)
	if result.BootstrappedAdministrator != nil || len(f.mutations()) != 0 {
		t.Fatalf("result=%+v mutations=%v", result, f.mutations())
	}
}

func TestEnsureGroupsCreatesAndCorrectsRoles(t *testing.T) {
	f := newFakeAK(t)
	f.groups = []GroupRecord{
		{PK: spk("nas_admin"), Name: RoleAdmin(), Superuser: false},
		{PK: spk("nas_users"), Name: RoleUser(), Superuser: true},
		{PK: spk("nas_guests"), Name: RoleGuest()},
	}
	addUser(f, 1, "admin", true, "nas_admin")
	result, err := EnsureGroups(f)
	noError(t, err)
	wantJSON(t, result.CreatedGroups, `["nas_disabled"]`)
	wantJSON(t, result.CorrectedSuperuserGroups, `["nas_admin", "nas_users"]`)
	for _, g := range f.groups {
		if g.Superuser != (g.Name == RoleAdmin()) {
			t.Errorf("%s superuser = %v", g.Name, g.Superuser)
		}
	}
	if len(f.groups) != 4 {
		t.Fatalf("groups = %v", f.groups)
	}
}

func TestEnsureGroupsBootstrapsAkadminAndFailsWithoutIt(t *testing.T) {
	f := newFakeAK(t)
	baseRoleGroups(f)
	addUser(f, 1, "akadmin", true)
	result, err := EnsureGroups(f)
	noError(t, err)
	if result.BootstrappedAdministrator == nil || *result.BootstrappedAdministrator != "akadmin" {
		t.Fatalf("result = %+v", result)
	}
	if !reflect.DeepEqual(f.mutations(), []string{"AddGroupUser nas_admin 1"}) {
		t.Fatalf("mutations = %v", f.mutations())
	}

	// A disabled member leaves the group without a usable administrator.
	f = newFakeAK(t)
	baseRoleGroups(f)
	addUser(f, 1, "akadmin", true)
	addUser(f, 2, "former", false, "nas_admin")
	result, err = EnsureGroups(f)
	noError(t, err)
	if result.BootstrappedAdministrator == nil {
		t.Fatal("a disabled administrator counted as enabled")
	}

	for name, build := range map[string]func(*fakeAK){
		"absent":   func(f *fakeAK) {},
		"inactive": func(f *fakeAK) { addUser(f, 1, "akadmin", false) },
		"nonnumeric": func(f *fakeAK) {
			f.users = append(f.users, UserRecord{PK: spk("uuid"), Username: "akadmin", Active: true})
		},
	} {
		f := newFakeAK(t)
		baseRoleGroups(f)
		build(f)
		_, err := EnsureGroups(f)
		if err == nil {
			t.Errorf("%s: no error", name)
		}
		if len(f.mutations()) != 0 {
			t.Errorf("%s: mutations %v", name, f.mutations())
		}
	}
}

func TestVerifyTokenReportsReservedGroupPresence(t *testing.T) {
	f := newFakeAK(t)
	f.groups = []GroupRecord{{PK: spk("a"), Name: RoleAdmin()}, {PK: spk("u"), Name: RoleUser()}, {PK: spk("g"), Name: RoleGuest()}}
	result, err := VerifyToken(f)
	noError(t, err)
	if !result.OK {
		t.Fatalf("result = %+v", result)
	}
	wantJSON(t, result.ReservedGroupsMissing, `["nas_disabled"]`)
	wantJSON(t, result.ReservedGroupsPresent, `["nas_admin", "nas_guests", "nas_users"]`)
}

func TestPortalProxyReconcilesProviderApplicationAndEmbeddedOutpostForPublicHosts(t *testing.T) {
	for _, hostText := range []string{"nas.local", "nas-test.local:8443"} {
		t.Run(hostText, func(t *testing.T) {
			host := must(NewPublicHost(hostText))
			f := newFakeAK(t)
			f.outposts[0].Config = OutpostConfig{"existing": rawString("value")}
			result, err := EnsurePortalProxy(f, host, "/identity")
			noError(t, err)
			if result != (LauncherResult{Provider: "NAS Portal", Application: "nas-portal"}) {
				t.Fatalf("result = %+v", result)
			}
			if len(f.providers) != 1 || len(f.apps) != 1 {
				t.Fatalf("providers=%d apps=%d", len(f.providers), len(f.apps))
			}
			settings := must(f.providers[0].Settings())
			wantJSON(t, settings, fmt.Sprintf(`{"name": "NAS Portal", "mode": "forward_single", "external_host": "https://%s",
				"internal_host": "http://127.0.0.1:8080", "internal_host_ssl_validation": false,
				"property_mappings": ["mapping-openid", "mapping-email", "mapping-profile", "mapping-entitlements", "mapping-proxy"],
				"authentication_flow": "authentication", "authorization_flow": "authorization", "invalidation_flow": "invalidation"}`, hostText))
			if f.apps[0].MetaLaunchURL != "https://"+hostText || *f.apps[0].Provider != pk(11) {
				t.Fatalf("app = %+v", f.apps[0])
			}
			wantJSON(t, f.outposts[0], fmt.Sprintf(`{"pk": 7, "managed": %q, "providers": [11], "config": {"existing": "value",
				"authentik_host": "https://%s/identity/", "authentik_host_browser": "https://%s/identity/"}}`,
				embeddedOutpostManaged, hostText, hostText))
		})
	}
}

func TestPortalProxyWaitsForAuthentikDefaultFlows(t *testing.T) {
	record := noSleep(t)
	f := newFakeAK(t)
	calls := 0
	waiting := &flowWaiter{fakeAK: f, empty: 1, calls: &calls}
	_, err := EnsurePortalProxy(waiting, testHost, "/identity")
	noError(t, err)
	if !reflect.DeepEqual(record.durations, []time.Duration{time.Second}) {
		t.Fatalf("sleeps = %v", record.durations)
	}
}

type flowWaiter struct {
	*fakeAK
	empty int
	calls *int
}

func (w *flowWaiter) Flows() ([]FlowRecord, error) {
	*w.calls++
	if *w.calls <= w.empty {
		return nil, nil
	}
	return w.fakeAK.Flows()
}

func TestDefaultFlowsAndMappingsFailAfterTheirWaitBudget(t *testing.T) {
	noSleep(t)
	previous := defaultFlowWait
	defaultFlowWait = 0
	defer func() { defaultFlowWait = previous }()
	f := newFakeAK(t)
	f.flows = f.flows[:1]
	_, err := DefaultFlows(f)
	wantError(t, err, "default flow(s) are missing: default-provider-authorization-implicit-consent, default-invalidation-flow")
	f.mappings = f.mappings[:1]
	_, err = DefaultProxyPropertyMappings(f)
	wantError(t, err, "scope mapping(s) are missing: email, profile, entitlements, ak_proxy")
}

func TestProxyProviderWaitsForAllIdentityHeaderScopeMappings(t *testing.T) {
	record := noSleep(t)
	f := newFakeAK(t)
	calls := 0
	waiter := &mappingWaiter{fakeAK: f, calls: &calls}
	got, err := DefaultProxyPropertyMappings(waiter)
	noError(t, err)
	if len(got) != 5 || got[0].String() != "mapping-openid" || got[4].String() != "mapping-proxy" {
		t.Fatalf("mappings = %v", got)
	}
	if !reflect.DeepEqual(record.durations, []time.Duration{time.Second}) {
		t.Fatalf("sleeps = %v", record.durations)
	}
}

type mappingWaiter struct {
	*fakeAK
	calls *int
}

func (w *mappingWaiter) ScopeMappings() ([]ScopeMappingRecord, error) {
	*w.calls++
	if *w.calls == 1 {
		return w.fakeAK.mappings[:1], nil
	}
	return w.fakeAK.mappings, nil
}

func TestCockpitLauncherUsesForwardSingleProxyProvider(t *testing.T) {
	f := newFakeAK(t)
	f.outposts[0].PK = pk(7)
	result, err := EnsureCockpitLauncher(f, testHost)
	noError(t, err)
	if result.Provider != "NAS Cockpit" || result.Application != "nas-cockpit" {
		t.Fatalf("result = %+v", result)
	}
	settings := must(f.providers[0].Settings())
	if settings.Mode != "forward_single" || settings.ExternalHost != "https://nas.local/cockpit/" || settings.InternalHost != "http://127.0.0.1:9092" {
		t.Fatalf("settings = %+v", settings)
	}
	if f.apps[0].MetaLaunchURL != "https://nas.local/cockpit/" || !reflect.DeepEqual(f.outposts[0].Providers, []PK{pk(11)}) {
		t.Fatalf("app=%+v outpost=%+v", f.apps[0], f.outposts[0])
	}
	if len(f.outposts[0].Config) != 0 {
		t.Fatalf("cockpit must not touch outpost config: %v", f.outposts[0].Config)
	}
}

func TestSetupLauncherIsProviderBackedAndAssignedToEmbeddedOutpost(t *testing.T) {
	f := newFakeAK(t)
	f.apps = []ApplicationRecord{{Name: "NAS Setup", Slug: "nas-setup"}}
	host := must(NewPublicHost("nas-test.local:8443"))
	_, err := EnsureSetupLauncher(f, host)
	noError(t, err)
	app := f.apps[0]
	if app.Provider == nil || *app.Provider != pk(11) || app.MetaLaunchURL != "https://nas-test.local:8443/setup/" ||
		app.MetaPublisher != "NAS" || app.OpenInNewTab {
		t.Fatalf("app = %+v", app)
	}
	if !reflect.DeepEqual(f.outposts[0].Providers, []PK{pk(11)}) {
		t.Fatalf("outpost = %+v", f.outposts[0])
	}
	if got := f.called("UpdateApplication nas-setup"); len(got) != 1 {
		t.Fatalf("calls = %v", f.calls)
	}
}

func TestBootstrapIdentityRetriesBlueprintStartupRaces(t *testing.T) {
	record := noSleep(t)
	f := newFakeAK(t)
	baseRoleGroups(f)
	addUser(f, 1, "admin", true, "nas_admin")
	attempts := 0
	f.fail = func(op, arg string) error { return nil }
	racing := &groupRacer{fakeAK: f, failures: 1, attempts: &attempts}
	result, err := BootstrapIdentity(racing, testHost, "/identity")
	noError(t, err)
	if len(record.durations) != 1 {
		t.Fatalf("attempts=%d sleeps=%v", attempts, record.durations)
	}
	if result.Portal.Application != "nas-portal" || result.Cockpit.Application != "nas-cockpit" || result.Setup.Application != "nas-setup" {
		t.Fatalf("result = %+v", result)
	}
}

type groupRacer struct {
	*fakeAK
	failures int
	attempts *int
}

func (g *groupRacer) Groups() ([]GroupRecord, error) {
	*g.attempts++
	if g.failures > 0 {
		g.failures--
		return nil, syncErr("race")
	}
	return g.fakeAK.Groups()
}

func TestBootstrapIdentityKeepsPermanentFailuresBounded(t *testing.T) {
	record := noSleep(t)
	attempts := 0
	racer := &groupRacer{fakeAK: newFakeAK(t), failures: 100, attempts: &attempts}
	_, err := BootstrapIdentity(racer, testHost, "/identity")
	wantError(t, err, "race")
	if attempts != bootstrapAttempts || len(record.durations) != bootstrapAttempts-1 { // one Groups call per failed attempt
		t.Fatalf("attempts=%d sleeps=%d", attempts, len(record.durations))
	}
}

// tokenlessAK refuses the token until its worker has created it.
type tokenlessAK struct {
	*fakeAK
	refusals int
}

func (a *tokenlessAK) Groups() ([]GroupRecord, error) {
	if a.refusals > 0 {
		a.refusals--
		return nil, &SyncError{Status: http.StatusForbidden, Msg: "Token invalid/expired"}
	}
	return a.fakeAK.Groups()
}

func TestBootstrapIdentityWaitsForTheToken(t *testing.T) {
	record := noSleep(t)
	f := newFakeAK(t)
	baseRoleGroups(f)
	addUser(f, 1, "admin", true, "nas_admin")
	slow := &tokenlessAK{fakeAK: f, refusals: 60}
	if _, err := BootstrapIdentity(slow, testHost, "/identity"); err != nil {
		t.Fatal(err)
	}
	if len(record.durations) != 60 {
		t.Fatalf("waited %d times", len(record.durations))
	}

	previous := bootstrapTokenWait
	bootstrapTokenWait = 0
	t.Cleanup(func() { bootstrapTokenWait = previous })
	_, err := BootstrapIdentity(&tokenlessAK{fakeAK: f, refusals: 1 << 30}, testHost, "/identity")
	wantError(t, err, "Token invalid")
}

type brokenGroups struct {
	*fakeAK
	calls int
}

func (b *brokenGroups) Groups() ([]GroupRecord, error) {
	b.calls++
	return nil, errors.New("disk exploded")
}

func TestBootstrapIdentityDoesNotRetryNonSyncErrors(t *testing.T) {
	noSleep(t)
	broken := &brokenGroups{fakeAK: newFakeAK(t)}
	_, err := BootstrapIdentity(broken, testHost, "/identity")
	wantError(t, err, "disk exploded")
	if broken.calls != 1 {
		t.Fatalf("calls = %d", broken.calls)
	}
}

func provisionAK(t *testing.T, existing bool) *fakeAK {
	f := newFakeAK(t)
	f.outposts[0].PK = spk("embedded-outpost")
	f.roles = []RoleRecord{{PK: spk("role"), Name: AutomationRole}}
	if existing {
		addUser(f, 42, identityrule.AutomationUser, true)
		f.users[0].Type = "service_account"
	}
	return f
}

func TestProvisionRuntimeTokenCreatesServiceAccountBindingAndToken(t *testing.T) {
	f := provisionAK(t, false)
	first, err := ProvisionRuntimeToken(f, 0)
	noError(t, err)
	if runtime := secretText(first.Runtime); len(runtime) < 43 || secretText(first.Outpost) != f.outpostKey {
		t.Fatal("unexpected runtime tokens")
	}
	want := []string{"CreateServiceAccount nas-automation", "AddRoleUser role 42"}
	if got := f.mutations()[:2]; !reflect.DeepEqual(got, want) {
		t.Fatalf("mutations = %v", f.mutations())
	}
	if len(f.called("CreateToken")) != 1 || len(f.called("SetTokenKey nas-automation-api")) != 1 || len(f.called("OutpostTokenKey embedded-outpost")) != 1 {
		t.Fatalf("calls = %v", f.calls)
	}
	f = provisionAK(t, true)
	f.tokens[automationTokenIdentifier] = TokenRecord{Identifier: automationTokenIdentifier, Intent: "api", User: pk(42)}
	second, err := ProvisionRuntimeToken(f, 0)
	noError(t, err)
	if len(f.called("CreateToken")) != 0 || len(f.called("CreateServiceAccount")) != 0 {
		t.Fatalf("existing account/token must be reused: %v", f.calls)
	}
	if secretText(first.Runtime) == secretText(second.Runtime) {
		t.Fatal("the runtime token was reused")
	}
}

func TestProvisionRuntimeTokenNeverKeysAForeignTokenOrAccount(t *testing.T) {
	for name, token := range map[string]TokenRecord{
		"other owner":  {Identifier: automationTokenIdentifier, Intent: "api", User: pk(1)},
		"other intent": {Identifier: automationTokenIdentifier, Intent: "recovery", User: pk(42)},
	} {
		f := provisionAK(t, true)
		f.tokens[automationTokenIdentifier] = token
		_, err := ProvisionRuntimeToken(f, 0)
		wantError(t, err, "does not belong")
		if len(f.called("SetTokenKey")) != 0 {
			t.Errorf("%s: key set on a foreign token", name)
		}
	}
	for name, change := range map[string]func(*UserRecord){
		"login account": func(u *UserRecord) { u.Type = "internal" },
		"disabled":      func(u *UserRecord) { u.Active = false },
	} {
		f := provisionAK(t, true)
		change(&f.users[0])
		_, err := ProvisionRuntimeToken(f, 0)
		wantError(t, err, "not an enabled service account")
		if len(f.mutations()) != 0 {
			t.Errorf("%s: mutations %v", name, f.mutations())
		}
	}
}

func TestProvisionRuntimeTokenRequiresOneEmbeddedOutpost(t *testing.T) {
	managed := embeddedOutpostManaged
	for name, outposts := range map[string][]OutpostRecord{
		"none": nil,
		"two":  {{PK: spk("a"), Managed: &managed}, {PK: spk("b"), Managed: &managed}},
	} {
		f := provisionAK(t, true)
		f.outposts = outposts
		_, err := ProvisionRuntimeToken(f, 0)
		if err == nil || !strings.Contains(err.Error(), "exactly one embedded outpost") {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func TestProvisionRuntimeTokenRejectsMissingRoleAndBadAccounts(t *testing.T) {
	noSleep(t)
	f := provisionAK(t, true)
	f.roles = nil
	_, err := ProvisionRuntimeToken(f, 0)
	wantError(t, err, "automation role is missing")

	f = provisionAK(t, false)
	f.users = []UserRecord{{PK: spk("uuid"), Username: identityrule.AutomationUser, Type: "service_account", Active: true}}
	_, err = ProvisionRuntimeToken(f, 0)
	wantError(t, err, "no numeric primary key")
}

func TestProvisionRuntimeTokenWaitsForTheAutomationRole(t *testing.T) {
	record := noSleep(t)
	f := provisionAK(t, true)
	waiter := &roleWaiter{fakeAK: f, missing: 2}
	_, err := ProvisionRuntimeToken(waiter, time.Hour)
	noError(t, err)
	if len(record.durations) != 2 {
		t.Fatalf("sleeps = %v", record.durations)
	}
}

type roleWaiter struct {
	*fakeAK
	missing int
}

func (w *roleWaiter) FindRole(name string) (*RoleRecord, error) {
	if w.missing > 0 {
		w.missing--
		return nil, nil
	}
	return w.fakeAK.FindRole(name)
}

func TestRetireSetupApplication(t *testing.T) {
	f := newFakeAK(t)
	result, err := RetireSetupApplication(f)
	noError(t, err)
	if result != (RetireResult{Slug: "nas-setup", Absent: true}) || len(f.mutations()) != 0 {
		t.Fatalf("result = %+v", result)
	}

	f = newFakeAK(t)
	f.apps = []ApplicationRecord{{Slug: "nas-setup"}}
	result, err = RetireSetupApplication(f)
	noError(t, err)
	if result != (RetireResult{Slug: "nas-setup", Removed: true, Absent: true}) || len(f.apps) != 0 {
		t.Fatalf("result = %+v", result)
	}

	// A failed delete is tolerated once the application is provably gone.
	f = newFakeAK(t)
	f.apps = []ApplicationRecord{{Slug: "nas-setup"}}
	f.failAfter = func(op, _ string) error {
		if op == "DeleteApplication" {
			return syncErr("lost response")
		}
		return nil
	}
	result, err = RetireSetupApplication(f)
	noError(t, err)
	if !result.Removed {
		t.Fatalf("result = %+v", result)
	}

	// A failed delete with the application still present is an error.
	f = newFakeAK(t)
	f.apps = []ApplicationRecord{{Slug: "nas-setup"}}
	f.fail = func(op, _ string) error {
		if op == "DeleteApplication" {
			return syncErr("HTTP 500")
		}
		return nil
	}
	_, err = RetireSetupApplication(f)
	wantError(t, err, "HTTP 500")
}

func TestLoadModelReadsUsersAndGroups(t *testing.T) {
	f := newFakeAK(t)
	baseRoleGroups(f)
	addUser(f, 1, "admin", true, "nas_admin")
	model, err := LoadModel(f)
	noError(t, err)
	if len(model.Administrators) != 1 {
		t.Fatalf("administrators = %v", model.Administrators)
	}
}
