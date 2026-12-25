package identity

import (
	"encoding/json"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/identityplan"
)

// RequiredProxyScopes are the scope mappings forward auth needs for identity headers.
var RequiredProxyScopes = []string{"openid", "email", "profile", "entitlements", "ak_proxy"}

// LauncherResult names a reconciled proxy application.
type LauncherResult struct {
	Provider    string `json:"provider"`
	Application string `json:"application"`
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

func applicationWith(applications []ApplicationRecord, slug string) *ApplicationRecord {
	at := slices.IndexFunc(applications, func(a ApplicationRecord) bool { return a.Slug == slug })
	if at < 0 {
		return nil
	}
	return &applications[at]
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
	applicationBefore := applicationWith(applications, slug)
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
			err := changeApplication(a, identityplan.CreateApplication, payload)
			if HTTPStatus(err) == http.StatusBadRequest {
				// Authentik refused it, so this call created nothing. A blueprint
				// that starts at the same time may have been first.
				found, readErr := a.Applications()
				if readErr != nil {
					return readErr
				}
				before := applicationWith(found, slug)
				if before == nil {
					return err
				}
				applicationExisting, applicationRestoreNeeded = true, true
				applicationRestore = applicationRestoreFor(desiredApplication, *before, providerName)
				err = changeApplication(a, identityplan.UpdateApplication, payload)
			} else {
				applicationCreateAttempted = true
			}
			if err != nil {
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
			applicationCommitted = applicationWith(found, slug) != nil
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
