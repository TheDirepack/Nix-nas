package identity

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/identityplan"
	"github.com/TheDirepack/Nix-nas/go/internal/identityrule"
	"github.com/TheDirepack/Nix-nas/go/internal/secret"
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
func BootstrapIdentity(a Authentik, host PublicHost, authentikPath string) (BootstrapResult, error) {
	var lastErr error
	for attempt := 1; attempt <= bootstrapAttempts; attempt++ {
		result, err := bootstrapOnce(a, host, authentikPath)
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
	return maps.EqualFunc(a, b, func(x, y json.RawMessage) bool { return canonicalJSON(x) == canonicalJSON(y) })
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
			if err := updateProvider(a, providerName, providerPK, desiredProvider); err != nil {
				return err
			}
		} else {
			providerCreateAttempted = true
			ap, err := providerApproval(identityplan.CreateProvider, providerName, PK{})
			if err != nil {
				return err
			}
			created, err := a.CreateProxyProvider(ap, desiredProvider)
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
			if err := changeApplication(a, identityplan.UpdateApplication, payload); err != nil {
				return err
			}
		} else {
			applicationCreateAttempted = true
			if err := changeApplication(a, identityplan.CreateApplication, payload); err != nil {
				return err
			}
		}
		applicationCommitted = true

		desiredProviders := providersBefore
		if !slices.Contains(providersBefore, providerPK) {
			desiredProviders = append(copyPKs(providersBefore), providerPK)
		}
		update := OutpostUpdate{Providers: desiredProviders}
		rollbackOutpost = OutpostUpdate{Providers: providersBefore}
		configChanged := spec.outpostConfigPatch != nil && !configEqual(desiredConfig, configBefore)
		if spec.outpostConfigPatch != nil {
			update.Config, rollbackOutpost.Config = &desiredConfig, &configBefore
		}
		if !slices.Contains(providersBefore, providerPK) || configChanged {
			outpostRestoreNeeded = true
			return updateOutpost(a, *outpost, update)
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
		rollback("embedded outpost", func() error { return updateOutpost(a, *outpost, rollbackOutpost) })
	}
	switch {
	case applicationExisting && applicationRestoreNeeded:
		rollback("application", func() error { return changeApplication(a, identityplan.UpdateApplication, applicationRestore) })
	case applicationCommitted:
		rollback("application", func() error { return deleteApplication(a, slug) })
	}
	switch {
	case providerExisting && providerCommitted:
		rollback("provider", func() error { return updateProvider(a, providerName, providerPK, providerRestore) })
	case providerCommitted && !providerPK.IsZero():
		rollback("provider", func() error { return deleteProvider(a, providerName, providerPK) })
	}
	if len(rollbackErrors) > 0 {
		return LauncherResult{}, syncErrFrom(applyErr, "Authentik %s reconciliation failed and rollback incomplete: %s",
			providerName, strings.Join(rollbackErrors, "; "))
	}
	return LauncherResult{}, applyErr
}

// The launcher objects are fixed by name, so their approvals depend on no
// live state.
func providerApproval(kind identityplan.Kind, name string, key PK) (*identityplan.Approval, error) {
	ap, refusal := newRead().ApproveProvider(kind, name, key.String())
	if refusal != identityplan.Approved {
		return nil, refused(refusal, name)
	}
	return ap, nil
}

func updateProvider(a Authentik, name string, key PK, settings ProviderSettings) error {
	ap, err := providerApproval(identityplan.UpdateProvider, name, key)
	if err != nil {
		return err
	}
	return a.UpdateProxyProvider(ap, settings)
}

func deleteProvider(a Authentik, name string, key PK) error {
	ap, err := providerApproval(identityplan.DeleteProvider, name, key)
	if err != nil {
		return err
	}
	return a.DeleteProxyProvider(ap)
}

func applicationApproval(kind identityplan.Kind, slug string) (*identityplan.Approval, error) {
	ap, refusal := newRead().ApproveApplication(kind, slug)
	if refusal != identityplan.Approved {
		return nil, refused(refusal, slug)
	}
	return ap, nil
}

func changeApplication(a Authentik, kind identityplan.Kind, settings ApplicationSettings) error {
	ap, err := applicationApproval(kind, settings.Slug)
	if err != nil {
		return err
	}
	if kind == identityplan.CreateApplication {
		return a.CreateApplication(ap, settings)
	}
	return a.UpdateApplication(ap, settings)
}

func deleteApplication(a Authentik, slug string) error {
	ap, err := applicationApproval(identityplan.DeleteApplication, slug)
	if err != nil {
		return err
	}
	return a.DeleteApplication(ap)
}

func updateOutpost(a Authentik, outpost OutpostRecord, update OutpostUpdate) error {
	ap, refusal := newRead().ApproveOutpost(outpost.PK.String(), outpost.IsEmbedded())
	if refusal != identityplan.Approved {
		return refused(refusal, "the embedded outpost")
	}
	return a.UpdateOutpost(ap, update)
}

func rawString(s string) json.RawMessage {
	encoded, _ := json.Marshal(s)
	return encoded
}

// EnsurePortalProxy exposes the portal behind forward auth and advertises
// the public origin on the embedded outpost.
func EnsurePortalProxy(a Authentik, host PublicHost, authentikPath string) (LauncherResult, error) {
	browser := rawString("https://" + host.String() + authentikPath + "/")
	return ensureProxyApplication(a, proxySpec{
		providerName: identityplan.PortalProvider, slug: identityplan.PortalSlug,
		externalHost: "https://" + host.String(), internalHost: "http://127.0.0.1:8080",
		outpostConfigPatch: OutpostConfig{
			"authentik_host":         browser,
			"authentik_host_browser": browser,
		},
	})
}

// EnsureCockpitLauncher exposes Cockpit as a launcher application behind forward auth.
func EnsureCockpitLauncher(a Authentik, host PublicHost) (LauncherResult, error) {
	return ensureProxyApplication(a, proxySpec{providerName: identityplan.CockpitProvider, slug: identityplan.CockpitSlug,
		externalHost: "https://" + host.String() + "/cockpit/", internalHost: "http://127.0.0.1:9092"})
}

// EnsureSetupLauncher exposes first-start setup as one transactional update.
func EnsureSetupLauncher(a Authentik, host PublicHost) (LauncherResult, error) {
	return ensureProxyApplication(a, proxySpec{providerName: identityplan.SetupProvider, slug: setupApplicationSlug,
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
	if err := deleteApplication(a, setupApplicationSlug); err != nil {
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

const runtimeTokenBytes = 32

// RuntimeTokens are the two credentials bootstrap-runtime-token hands over.
type RuntimeTokens struct {
	Runtime secret.APIToken
	Outpost secret.APIToken
}

// Disclose prints both tokens to stdout, one per line.
func (t RuntimeTokens) Disclose() error {
	if err := secret.DiscloseToStdout("", t.Runtime, "\n"); err != nil {
		return err
	}
	return secret.DiscloseToStdout("", t.Outpost, "\n")
}

// Destroy wipes both tokens.
func (t RuntimeTokens) Destroy() { secret.DestroyAll(t.Runtime, t.Outpost) }

// automationAccount reads the runtime service account. An account of another
// type with that name could log in, so it is refused instead of adopted.
func automationAccount(a Authentik) (UserRecord, int64, error) {
	user, err := a.FindUser(identityrule.AutomationUser)
	if err != nil {
		return UserRecord{}, 0, err
	}
	if user == nil {
		return UserRecord{}, 0, syncErr("Authentik account %s is not an enabled service account", identityrule.AutomationUser)
	}
	if user.Type != identityplan.ServiceAccountType || !user.Active {
		return UserRecord{}, 0, syncErr("Authentik account %s is not an enabled service account", identityrule.AutomationUser)
	}
	pk, err := user.DetailPK()
	if err != nil {
		return UserRecord{}, 0, syncErr("Authentik automation service account has no numeric primary key")
	}
	return *user, pk, nil
}

// automationUser returns the key of the runtime service account, creating it
// if needed.
func automationUser(a Authentik) (int64, error) {
	user, err := a.FindUser(identityrule.AutomationUser)
	if err != nil {
		return 0, err
	}
	if user == nil {
		ap, refusal := newRead().ApproveServiceAccount(identityrule.AutomationUser, false)
		if refusal != identityplan.Approved {
			return 0, refused(refusal, identityrule.AutomationUser)
		}
		return a.CreateServiceAccount(ap)
	}
	_, pk, err := automationAccount(a)
	return pk, err
}

func tokenApproval(a Authentik, create bool) (*identityplan.Approval, error) {
	account, pk, err := automationAccount(a)
	if err != nil {
		return nil, err
	}
	token, err := a.FindToken(automationTokenIdentifier)
	if err != nil {
		return nil, err
	}
	tokenUser := ""
	if token != nil {
		if token.Intent != "api" {
			return nil, syncErr("Authentik token %s does not belong to %s", automationTokenIdentifier, identityrule.AutomationUser)
		}
		tokenUser = token.User.String()
	}
	if create != (token == nil) {
		return nil, syncErr("Authentik token %s changed while the runtime token was prepared", automationTokenIdentifier)
	}
	ap, refusal := newRead().ApproveToken(create, automationTokenIdentifier, account.Username, account.Type,
		strconv.FormatInt(pk, 10), tokenUser, account.Active)
	if refusal == identityplan.Foreign {
		return nil, syncErr("Authentik token %s does not belong to %s", automationTokenIdentifier, identityrule.AutomationUser)
	}
	if refusal != identityplan.Approved {
		return nil, refused(refusal, automationTokenIdentifier)
	}
	return ap, nil
}

// ProvisionRuntimeToken creates the automation service account, grants it
// the automation role, and issues a fresh runtime token. Every request
// follows a new read of the account it changes.
func ProvisionRuntimeToken(a Authentik, roleWait time.Duration) (RuntimeTokens, error) {
	if _, err := automationUser(a); err != nil {
		return RuntimeTokens{}, err
	}

	var role *RoleRecord
	var err error
	deadline := now().Add(max(roleWait, 0))
	for attempt := 1; ; attempt++ {
		if role, err = a.FindRole(AutomationRole); err != nil {
			return RuntimeTokens{}, err
		}
		if role != nil {
			break
		}
		remaining := deadline.Sub(now())
		if remaining <= 0 {
			return RuntimeTokens{}, syncErr("Authentik NAS automation role is missing; verify blueprint deployment")
		}
		sleep(min(retryDelay(attempt, ""), remaining))
	}
	account, userPK, err := automationAccount(a)
	if err != nil {
		return RuntimeTokens{}, err
	}
	grant, refusal := newRead().ApproveRoleGrant(role.Name, role.PK.String(), account.Username, account.Type,
		strconv.FormatInt(userPK, 10), account.Active)
	if refusal != identityplan.Approved {
		return RuntimeTokens{}, refused(refusal, AutomationRole)
	}
	if err := a.AddRoleUser(grant); err != nil {
		return RuntimeTokens{}, err
	}

	outposts, err := a.Outposts()
	if err != nil {
		return RuntimeTokens{}, err
	}
	var embedded []OutpostRecord
	for _, outpost := range outposts {
		if outpost.IsEmbedded() {
			embedded = append(embedded, outpost)
		}
	}
	if len(embedded) != 1 || embedded[0].PK.IsZero() {
		return RuntimeTokens{}, syncErr("Authentik must expose exactly one embedded outpost before runtime token handoff")
	}
	token, err := a.FindToken(automationTokenIdentifier)
	if err != nil {
		return RuntimeTokens{}, err
	}
	if token == nil {
		ap, err := tokenApproval(a, true)
		if err != nil {
			return RuntimeTokens{}, err
		}
		if err := a.CreateToken(ap, "NixOS NAS runtime identity reconciliation"); err != nil {
			return RuntimeTokens{}, err
		}
	} else if token.Intent != "api" || token.User != NewPKInt(userPK) {
		return RuntimeTokens{}, syncErr("Authentik token %s does not belong to %s", automationTokenIdentifier, identityrule.AutomationUser)
	}
	outpostToken, err := a.OutpostTokenKey(embedded[0].PK)
	if err != nil {
		return RuntimeTokens{}, err
	}
	key, err := secret.RandomHex(runtimeTokenBytes)
	if err != nil {
		outpostToken.Secret().Destroy()
		return RuntimeTokens{}, err
	}
	runtimeToken, err := secret.NewAPIToken(key.Secret(), "runtime token")
	if err == nil {
		var ap *identityplan.Approval
		if ap, err = tokenApproval(a, false); err == nil {
			err = a.SetTokenKey(ap, runtimeToken)
		}
	}
	if err != nil {
		secret.DestroyAll(key, outpostToken)
		return RuntimeTokens{}, err
	}
	return RuntimeTokens{Runtime: runtimeToken, Outpost: outpostToken}, nil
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
