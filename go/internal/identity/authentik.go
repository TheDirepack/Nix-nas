package identity

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// Waits and retry budgets; tests shorten them.
var (
	defaultFlowWait   = 90 * time.Second
	bootstrapAttempts = 4
)

// RequiredProxyScopes are the scope mappings forward auth needs for identity headers.
var RequiredProxyScopes = []string{"openid", "email", "profile", "entitlements", "ak_proxy"}

const (
	embeddedOutpostManaged = "goauthentik.io/outposts/embedded"
	setupApplicationSlug   = "nas-setup"

	// AutomationRole is the Authentik role granted to the runtime service account.
	AutomationRole = "NAS automation"
	// AutomationUser is the runtime service account.
	AutomationUser = "nas-automation"
	// #nosec G101 -- public Authentik token identifier.
	automationTokenIdentifier = "nas-automation-api"
)

// GroupsResult reports the base-role reconciliation.
type GroupsResult struct {
	CreatedGroups             []string `json:"createdGroups"`
	CorrectedSuperuserGroups  []string `json:"correctedSuperuserGroups"`
	BootstrappedAdministrator *string  `json:"bootstrappedAdministrator"`
	Note                      string   `json:"note"`
}

// LauncherResult names a reconciled proxy application.
type LauncherResult struct {
	Provider    string `json:"provider"`
	Application string `json:"application"`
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
func BootstrapIdentity(a Authentik, host PublicHost) (BootstrapResult, error) {
	var lastErr error
	for attempt := 1; attempt <= bootstrapAttempts; attempt++ {
		result, err := bootstrapOnce(a, host)
		if err == nil {
			return result, nil
		}
		lastErr = err
		if !IsSyncError(err) || attempt >= bootstrapAttempts {
			return BootstrapResult{}, err
		}
		diagnostic(fmt.Sprintf("nas-identity-sync: Authentik bootstrap reconciliation raced with startup; "+
			"retrying attempt %d/%d", attempt+1, bootstrapAttempts))
		sleep(retryDelay(attempt, ""))
	}
	return BootstrapResult{}, lastErr
}

func bootstrapOnce(a Authentik, host PublicHost) (BootstrapResult, error) {
	var result BootstrapResult
	var err error
	if result.Groups, err = EnsureGroups(a); err != nil {
		return BootstrapResult{}, err
	}
	if result.Portal, err = EnsurePortalProxy(a, host); err != nil {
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
// explicit administrator member.
func EnsureGroups(a Authentik) (GroupsResult, error) {
	existing, err := a.Groups()
	if err != nil {
		return GroupsResult{}, err
	}
	result := GroupsResult{CreatedGroups: []string{}, CorrectedSuperuserGroups: []string{},
		Note: RoleAdmin().String() + " is the only Authentik superuser group. It may contain " +
			"multiple fully trusted administrators; application capability assignments remain Authentik-owned."}
	for _, role := range Roles() {
		wantSuperuser := role == RoleAdmin()
		current, found := findGroup(existing, role)
		switch {
		case !found:
			if err := a.CreateGroup(role, wantSuperuser); err != nil {
				return GroupsResult{}, err
			}
			result.CreatedGroups = append(result.CreatedGroups, role.String())
		case current.Superuser != wantSuperuser:
			if err := a.SetGroupSuperuser(current.PK, wantSuperuser); err != nil {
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
	if len(admin.Members) > 0 {
		return result, nil
	}
	users, err := a.Users()
	if err != nil {
		return GroupsResult{}, err
	}
	for _, user := range users {
		if user.Username != bootstrapAdministrator || !user.Active {
			continue
		}
		pk, err := user.DetailPK()
		if err != nil {
			return GroupsResult{}, syncErr("Authentik akadmin does not expose the numeric user ID required for group membership")
		}
		if err := a.AddGroupUser(admin.PK, pk); err != nil {
			return GroupsResult{}, err
		}
		name := bootstrapAdministrator
		result.BootstrappedAdministrator = &name
		return result, nil
	}
	return GroupsResult{}, syncErr("%s has no enabled members and the default akadmin account "+
		"could not be found. Add an enabled user explicitly to the group.", RoleAdmin())
}

type flowSlot struct{ field, slug string }

var defaultFlowSlugs = []flowSlot{
	{"authentication_flow", "default-authentication-flow"},
	{"authorization_flow", "default-provider-authorization-implicit-consent"},
	{"invalidation_flow", "default-invalidation-flow"},
}

// DefaultFlows waits for Authentik's default flows and returns their keys by slug.
func DefaultFlows(a Authentik) (map[string]PK, error) {
	deadline := now().Add(defaultFlowWait)
	for {
		listed, err := a.Flows()
		if err != nil {
			return nil, err
		}
		flows := map[string]PK{}
		for _, flow := range listed {
			flows[flow.Slug] = flow.PK
		}
		var missing []string
		for _, slot := range defaultFlowSlugs {
			if _, ok := flows[slot.slug]; !ok {
				missing = append(missing, slot.slug)
			}
		}
		if len(missing) == 0 {
			return flows, nil
		}
		if !now().Before(deadline) {
			return nil, syncErr("Authentik default flow(s) are missing: %s", strings.Join(missing, ", "))
		}
		sleep(time.Second)
	}
}

// DefaultProxyPropertyMappings waits for the scope mappings forward-auth
// identity headers need and returns their keys in RequiredProxyScopes order.
func DefaultProxyPropertyMappings(a Authentik) ([]PK, error) {
	deadline := now().Add(defaultFlowWait)
	for {
		mappings, err := a.ScopeMappings()
		if err != nil {
			return nil, err
		}
		byScope := map[string]PK{}
		for _, mapping := range mappings {
			if mapping.ScopeName != "" {
				byScope[mapping.ScopeName] = mapping.PK
			}
		}
		var missing []string
		values := make([]PK, 0, len(RequiredProxyScopes))
		for _, scope := range RequiredProxyScopes {
			if pk, ok := byScope[scope]; ok {
				values = append(values, pk)
			} else {
				missing = append(missing, scope)
			}
		}
		if len(missing) == 0 {
			return values, nil
		}
		if !now().Before(deadline) {
			return nil, syncErr("Authentik default proxy scope mapping(s) are missing: %s", strings.Join(missing, ", "))
		}
		sleep(time.Second)
	}
}

type appMetadata struct {
	description  string
	publisher    string
	openInNewTab bool
}

type proxySpec struct {
	providerName       string
	slug               string
	externalHost       string
	internalHost       string
	metadata           *appMetadata
	outpostConfigPatch OutpostConfig
}

func typeLabel(err error) string {
	if IsSyncError(err) {
		return "SyncError"
	}
	return "error"
}

func configEqual(a, b OutpostConfig) bool {
	if len(a) != len(b) {
		return false
	}
	for key, value := range a {
		other, ok := b[key]
		if !ok || canonicalJSON(value) != canonicalJSON(other) {
			return false
		}
	}
	return true
}

func containsPK(list []PK, pk PK) bool {
	for _, item := range list {
		if item == pk {
			return true
		}
	}
	return false
}

func copyPKs(list []PK) []PK { return append([]PK{}, list...) }

func copyConfig(config OutpostConfig) OutpostConfig {
	out := OutpostConfig{}
	for key, value := range config {
		out[key] = value
	}
	return out
}

func applicationRestoreFor(desired ApplicationSettings, before ApplicationRecord, providerName string) ApplicationSettings {
	restore := ApplicationSettings{Name: orText(before.Name, providerName), Slug: desired.Slug,
		Provider: before.Provider, MetaLaunchURL: before.MetaLaunchURL}
	if desired.MetaDescription != nil {
		restore.MetaDescription = &before.MetaDescription
	}
	if desired.MetaPublisher != nil {
		restore.MetaPublisher = &before.MetaPublisher
	}
	if desired.OpenInNewTab != nil {
		restore.OpenInNewTab = &before.OpenInNewTab
	}
	return restore
}

// ensureProxyApplication reconciles one proxy application as a staged
// transaction: every dependency and rollback snapshot is read before the
// first write, and any failure restores the snapshot.
func ensureProxyApplication(a Authentik, spec proxySpec) (LauncherResult, error) {
	providerName, slug := spec.providerName, spec.slug
	flows, err := DefaultFlows(a)
	if err != nil {
		return LauncherResult{}, err
	}
	mappings, err := DefaultProxyPropertyMappings(a)
	if err != nil {
		return LauncherResult{}, err
	}
	desiredProvider := ProviderSettings{Name: providerName, Mode: "forward_single", ExternalHost: spec.externalHost,
		InternalHost: spec.internalHost, PropertyMappings: mappings}
	for _, slot := range defaultFlowSlugs {
		pk, ok := flows[slot.slug]
		if !ok {
			return LauncherResult{}, syncErr("Authentik flow %s is missing", slot.slug)
		}
		switch slot.field {
		case "authentication_flow":
			desiredProvider.AuthenticationFlow = pk
		case "authorization_flow":
			desiredProvider.AuthorizationFlow = pk
		default:
			desiredProvider.InvalidationFlow = pk
		}
	}
	desiredApplication := ApplicationSettings{Name: providerName, Slug: slug, MetaLaunchURL: spec.externalHost}
	if spec.metadata != nil {
		description, publisher, tab := spec.metadata.description, spec.metadata.publisher, spec.metadata.openInNewTab
		desiredApplication.MetaDescription, desiredApplication.MetaPublisher, desiredApplication.OpenInNewTab = &description, &publisher, &tab
	}

	providers, err := a.ProxyProviders()
	if err != nil {
		return LauncherResult{}, err
	}
	var providerBefore *ProviderRecord
	for i := range providers {
		if providers[i].Name == providerName {
			providerBefore = &providers[i]
			break
		}
	}
	applications, err := a.Applications()
	if err != nil {
		return LauncherResult{}, err
	}
	var applicationBefore *ApplicationRecord
	for i := range applications {
		if applications[i].Slug == slug {
			applicationBefore = &applications[i]
			break
		}
	}
	outposts, err := a.Outposts()
	if err != nil {
		return LauncherResult{}, err
	}
	var outpost *OutpostRecord
	for i := range outposts {
		if outposts[i].IsEmbedded() && !outposts[i].PK.IsZero() {
			outpost = &outposts[i]
			break
		}
	}
	if outpost == nil {
		return LauncherResult{}, syncErr("Authentik embedded outpost is missing")
	}
	providersBefore := copyPKs(outpost.Providers)
	configBefore := copyConfig(outpost.Config)
	desiredConfig := copyConfig(outpost.Config)
	for key, value := range spec.outpostConfigPatch {
		desiredConfig[key] = value
	}

	providerExisting := providerBefore != nil
	providerPK := PK{}
	var providerRestore ProviderSettings
	if providerExisting {
		providerPK = providerBefore.PK
		if providerPK.IsZero() {
			return LauncherResult{}, syncErr("Authentik %s provider has no primary key", providerName)
		}
		if providerRestore, err = providerBefore.Settings(); err != nil {
			return LauncherResult{}, err
		}
	}
	applicationExisting := applicationBefore != nil
	var applicationRestore ApplicationSettings
	if applicationExisting {
		applicationRestore = applicationRestoreFor(desiredApplication, *applicationBefore, providerName)
	}

	var (
		providerCommitted, providerCreateAttempted       bool
		applicationCommitted, applicationCreateAttempted bool
		applicationRestoreNeeded, outpostRestoreNeeded   bool
		rollbackOutpost                                  OutpostUpdate
	)
	apply := func() error {
		if providerExisting {
			// A failed PATCH may have reached Authentik before the client saw
			// the failure, so the snapshot is restored too.
			providerCommitted = true
			if err := a.UpdateProxyProvider(providerPK, desiredProvider); err != nil {
				return err
			}
		} else {
			providerCreateAttempted = true
			created, err := a.CreateProxyProvider(desiredProvider)
			if err != nil {
				return err
			}
			if created.IsZero() {
				return syncErr("Authentik %s provider has no primary key", providerName)
			}
			providerPK = created
			providerCommitted = true
		}
		payload := desiredApplication
		linked := providerPK
		payload.Provider = &linked
		if applicationExisting {
			applicationRestoreNeeded = true
			if err := a.UpdateApplication(slug, payload); err != nil {
				return err
			}
		} else {
			applicationCreateAttempted = true
			if err := a.CreateApplication(payload); err != nil {
				return err
			}
		}
		applicationCommitted = true

		desiredProviders := providersBefore
		if !containsPK(providersBefore, providerPK) {
			desiredProviders = append(copyPKs(providersBefore), providerPK)
		}
		update := OutpostUpdate{Providers: desiredProviders}
		rollbackOutpost = OutpostUpdate{Providers: providersBefore}
		configChanged := spec.outpostConfigPatch != nil && !configEqual(desiredConfig, configBefore)
		if spec.outpostConfigPatch != nil {
			update.Config, rollbackOutpost.Config = &desiredConfig, &configBefore
		}
		if !containsPK(providersBefore, providerPK) || configChanged {
			outpostRestoreNeeded = true
			return a.UpdateOutpost(outpost.PK, update)
		}
		return nil
	}

	applyErr := apply()
	if applyErr == nil {
		return LauncherResult{Provider: providerName, Application: slug}, nil
	}

	var rollbackErrors []string
	rollback := func(label string, operation func() error) {
		if err := operation(); err != nil {
			rollbackErrors = append(rollbackErrors, label+": "+typeLabel(err))
		}
	}
	// A non-idempotent POST can succeed upstream even when the response never
	// arrived. The snapshot proves these reserved objects did not exist
	// before, so rediscover the exact slug/name and remove any creation.
	if !applicationExisting && applicationCreateAttempted && !applicationCommitted {
		found, err := a.Applications()
		if err != nil {
			rollbackErrors = append(rollbackErrors, "application discovery: "+typeLabel(err))
		} else {
			for _, item := range found {
				applicationCommitted = applicationCommitted || item.Slug == slug
			}
		}
	}
	if !providerExisting && providerCreateAttempted && !providerCommitted {
		found, err := a.ProxyProviders()
		if err != nil {
			rollbackErrors = append(rollbackErrors, "provider discovery: "+typeLabel(err))
		}
		for _, item := range found {
			if item.Name != providerName {
				continue
			}
			if item.PK.IsZero() {
				rollbackErrors = append(rollbackErrors, "provider discovery: missing primary key")
			} else {
				providerPK, providerCommitted = item.PK, true
			}
			break
		}
	}
	if outpostRestoreNeeded {
		rollback("embedded outpost", func() error { return a.UpdateOutpost(outpost.PK, rollbackOutpost) })
	}
	switch {
	case applicationExisting && applicationRestoreNeeded:
		rollback("application", func() error { return a.UpdateApplication(slug, applicationRestore) })
	case applicationCommitted:
		rollback("application", func() error { return a.DeleteApplication(slug) })
	}
	switch {
	case providerExisting && providerCommitted:
		rollback("provider", func() error { return a.UpdateProxyProvider(providerPK, providerRestore) })
	case providerCommitted && !providerPK.IsZero():
		rollback("provider", func() error { return a.DeleteProxyProvider(providerPK) })
	}
	if len(rollbackErrors) > 0 {
		return LauncherResult{}, syncErrFrom(applyErr, "Authentik %s reconciliation failed and rollback incomplete: %s",
			providerName, strings.Join(rollbackErrors, "; "))
	}
	return LauncherResult{}, applyErr
}

func rawString(s string) json.RawMessage {
	encoded, _ := json.Marshal(s)
	return encoded
}

// EnsurePortalProxy exposes the portal behind forward auth and advertises
// the public origin on the embedded outpost.
func EnsurePortalProxy(a Authentik, host PublicHost) (LauncherResult, error) {
	return ensureProxyApplication(a, proxySpec{
		providerName: "NAS Portal", slug: "nas-portal",
		externalHost: "https://" + host.String(), internalHost: "http://127.0.0.1:8080",
		outpostConfigPatch: OutpostConfig{
			"authentik_host":         rawString("https://" + host.String() + "/identity/"),
			"authentik_host_browser": rawString("https://" + host.String() + "/identity/"),
		},
	})
}

// EnsureCockpitLauncher exposes Cockpit as a launcher application behind forward auth.
func EnsureCockpitLauncher(a Authentik, host PublicHost) (LauncherResult, error) {
	return ensureProxyApplication(a, proxySpec{providerName: "NAS Cockpit", slug: "nas-cockpit",
		externalHost: "https://" + host.String() + "/cockpit/", internalHost: "http://127.0.0.1:9092"})
}

// EnsureSetupLauncher exposes first-start setup as one transactional update.
func EnsureSetupLauncher(a Authentik, host PublicHost) (LauncherResult, error) {
	return ensureProxyApplication(a, proxySpec{providerName: "NAS Setup", slug: setupApplicationSlug,
		externalHost: "https://" + host.String() + "/setup/", internalHost: "http://127.0.0.1:8980",
		metadata: &appMetadata{description: "First-start setup for the NAS appliance", publisher: "NAS"}})
}

// RetireResult is the outcome of retiring the setup application.
type RetireResult struct {
	Slug    string `json:"slug"`
	Removed bool   `json:"removed"`
	Absent  bool   `json:"absent"`
}

// RetireSetupApplication deletes the one-time setup application and proves
// its absence on the canonical API.
func RetireSetupApplication(a Authentik) (RetireResult, error) {
	present, err := a.ApplicationPresent(setupApplicationSlug)
	if err != nil {
		return RetireResult{}, err
	}
	if !present {
		return RetireResult{Slug: setupApplicationSlug, Absent: true}, nil
	}
	if err := a.DeleteApplication(setupApplicationSlug); err != nil {
		if !IsSyncError(err) {
			return RetireResult{}, err
		}
		stillPresent, listErr := a.ApplicationPresent(setupApplicationSlug)
		if listErr != nil {
			return RetireResult{}, listErr
		}
		if stillPresent {
			return RetireResult{}, err
		}
	}
	stillPresent, err := a.ApplicationPresent(setupApplicationSlug)
	if err != nil {
		return RetireResult{}, err
	}
	if stillPresent {
		return RetireResult{}, syncErr("Authentik still lists the setup application after deletion")
	}
	return RetireResult{Slug: setupApplicationSlug, Removed: true, Absent: true}, nil
}

var randomToken = func() (string, error) {
	buf := make([]byte, 48)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// RuntimeTokenResult carries the issued secrets; it is printed only by the
// bootstrap-runtime-token command, whose contract is to hand them over.
type RuntimeTokenResult struct {
	CreatedServiceAccount bool   `json:"createdServiceAccount"`
	Role                  string `json:"role"`
	Username              string `json:"username"`
	Token                 string `json:"token"`
	OutpostToken          string `json:"outpostToken"`
}

// ProvisionRuntimeToken creates the automation service account, grants it
// the automation role, and issues a fresh runtime token.
func ProvisionRuntimeToken(a Authentik, roleWait time.Duration) (RuntimeTokenResult, error) {
	user, err := a.FindUser(AutomationUser)
	if err != nil {
		return RuntimeTokenResult{}, err
	}
	created := false
	var userPK int64
	if user == nil {
		if userPK, err = a.CreateServiceAccount(AutomationUser); err != nil {
			return RuntimeTokenResult{}, err
		}
		created = true
	} else if userPK, err = user.DetailPK(); err != nil {
		return RuntimeTokenResult{}, syncErr("Authentik automation service account has no numeric primary key")
	}

	var role *RoleRecord
	deadline := now().Add(max(roleWait, 0))
	for attempt := 1; ; attempt++ {
		if role, err = a.FindRole(AutomationRole); err != nil {
			return RuntimeTokenResult{}, err
		}
		if role != nil {
			break
		}
		remaining := deadline.Sub(now())
		if remaining <= 0 {
			return RuntimeTokenResult{}, syncErr("Authentik NAS automation role is missing; verify blueprint deployment")
		}
		sleep(min(retryDelay(attempt, ""), remaining))
	}
	if err := a.AddRoleUser(role.PK, userPK); err != nil {
		return RuntimeTokenResult{}, err
	}

	outposts, err := a.Outposts()
	if err != nil {
		return RuntimeTokenResult{}, err
	}
	var embedded []OutpostRecord
	for _, outpost := range outposts {
		if outpost.IsEmbedded() {
			embedded = append(embedded, outpost)
		}
	}
	if len(embedded) != 1 || embedded[0].PK.IsZero() {
		return RuntimeTokenResult{}, syncErr("Authentik must expose exactly one embedded outpost before runtime token handoff")
	}
	outpostKey, err := a.OutpostTokenKey(embedded[0].PK.String())
	if err != nil {
		return RuntimeTokenResult{}, err
	}
	exists, err := a.TokenExists(automationTokenIdentifier)
	if err != nil {
		return RuntimeTokenResult{}, err
	}
	if !exists {
		if err := a.CreateToken(TokenSettings{Identifier: automationTokenIdentifier, Intent: "api", User: userPK,
			Description: "NixOS NAS runtime identity reconciliation"}); err != nil {
			return RuntimeTokenResult{}, err
		}
	}
	generated, err := randomToken()
	if err != nil {
		return RuntimeTokenResult{}, err
	}
	runtimeToken, err := NewToken(generated)
	if err != nil {
		return RuntimeTokenResult{}, err
	}
	if err := a.SetTokenKey(automationTokenIdentifier, runtimeToken); err != nil {
		return RuntimeTokenResult{}, err
	}
	return RuntimeTokenResult{CreatedServiceAccount: created, Role: AutomationRole, Username: AutomationUser,
		Token: runtimeToken.Reveal(), OutpostToken: outpostKey.Reveal()}, nil
}

// VerifyResult reports what the runtime token can read.
type VerifyResult struct {
	OK                    bool     `json:"ok"`
	VerifiedPermissions   []string `json:"verifiedPermissions"`
	UsersReadable         bool     `json:"usersReadable"`
	GroupsReadable        bool     `json:"groupsReadable"`
	ReservedGroupsPresent []string `json:"reservedGroupsPresent"`
	ReservedGroupsMissing []string `json:"reservedGroupsMissing"`
}

// VerifyToken checks that the runtime token can read users and groups.
func VerifyToken(a Authentik) (VerifyResult, error) {
	if _, err := a.Users(); err != nil {
		return VerifyResult{}, err
	}
	groups, err := a.Groups()
	if err != nil {
		return VerifyResult{}, err
	}
	result := VerifyResult{OK: true, VerifiedPermissions: []string{"authentik_core.view_user", "authentik_core.view_group"},
		UsersReadable: true, GroupsReadable: true, ReservedGroupsPresent: []string{}, ReservedGroupsMissing: []string{}}
	roles := GroupSet{}
	for _, role := range Roles() {
		roles[role] = struct{}{}
	}
	for _, role := range roles.Sorted() {
		if _, ok := findGroup(groups, role); ok {
			result.ReservedGroupsPresent = append(result.ReservedGroupsPresent, role.String())
		} else {
			result.ReservedGroupsMissing = append(result.ReservedGroupsMissing, role.String())
		}
	}
	return result, nil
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
	if replacementName.IsBootstrap() {
		return RetireBootstrapResult{}, syncErr("The bootstrap administrator cannot be its own replacement")
	}
	users, err := a.Users()
	if err != nil {
		return RetireBootstrapResult{}, err
	}
	groups, err := a.Groups()
	if err != nil {
		return RetireBootstrapResult{}, err
	}
	adminGroup, found := findGroup(groups, RoleAdmin())
	if !found {
		return RetireBootstrapResult{}, syncErr("Authentik group %s is missing", RoleAdmin())
	}
	var replacement *UserRecord
	var bootstrap *UserRecord
	for i := range users {
		switch users[i].Username {
		case replacementName.String():
			replacement = &users[i]
		case bootstrapAdministrator:
			bootstrap = &users[i]
		}
	}
	isMember := false
	if replacement != nil {
		for _, member := range adminGroup.Members {
			isMember = isMember || member.PK == replacement.PK
		}
	}
	if replacement == nil || !replacement.Active || !isMember {
		return RetireBootstrapResult{}, syncErr("Chosen administrator %q is not an enabled explicit member of %s",
			administrator, RoleAdmin())
	}
	current := EnabledAdministratorNames(users, groups)
	if len(current) == 1 {
		if _, only := current[Username{s: bootstrapAdministrator}]; only {
			return RetireBootstrapResult{}, syncErr("Cannot retire akadmin: it is the only enabled administrator")
		}
	}
	if bootstrap != nil {
		pk, err := bootstrap.DetailPK()
		if err != nil {
			return RetireBootstrapResult{}, err
		}
		if err := a.DeleteUser(pk); err != nil {
			return RetireBootstrapResult{}, err
		}
	}
	return RetireBootstrapResult{Retired: bootstrapAdministrator, Verified: administrator}, nil
}
