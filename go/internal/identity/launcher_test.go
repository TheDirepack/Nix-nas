package identity

import (
	"reflect"
	"testing"
)

func failOnce(op string, err error) func(string, string) error {
	used := false
	return func(got, _ string) error {
		if got == op && !used {
			used = true
			return err
		}
		return nil
	}
}

func failOps(errs map[string]error) func(string, string) error {
	return func(op, _ string) error { return errs[op] }
}

func TestSetupLauncherValidatesEmbeddedOutpostBeforeFirstMutation(t *testing.T) {
	f := newFakeAK(t)
	f.outposts = nil
	_, err := EnsureSetupLauncher(f, testHost)
	wantError(t, err, "embedded outpost")
	if len(f.mutations()) != 0 {
		t.Fatalf("mutations = %v", f.mutations())
	}
}

func TestSetupApplicationFailureRemovesNewProvider(t *testing.T) {
	f := newFakeAK(t)
	f.fail = failOps(map[string]error{"CreateApplication": syncErr("injected application failure")})
	_, err := EnsureSetupLauncher(f, testHost)
	wantError(t, err, "injected application failure")
	if len(f.providers) != 0 || len(f.apps) != 0 {
		t.Fatalf("providers=%v apps=%v", f.providers, f.apps)
	}
	if last := f.mutations()[len(f.mutations())-1]; last != "DeleteProxyProvider 11" {
		t.Fatalf("last mutation = %s", last)
	}
}

func TestSetupOutpostFailureRemovesNewApplicationThenProvider(t *testing.T) {
	f := newFakeAK(t)
	f.fail = failOnce("UpdateOutpost", syncErr("injected outpost failure"))
	_, err := EnsureSetupLauncher(f, testHost)
	wantError(t, err, "injected outpost failure")
	if len(f.providers) != 0 || len(f.apps) != 0 || len(f.outposts[0].Providers) != 0 {
		t.Fatalf("providers=%v apps=%v outpost=%v", f.providers, f.apps, f.outposts[0].Providers)
	}
	// The outpost rollback precedes the application and provider removal.
	m := f.mutations()
	n := len(m)
	if m[n-3][:13] != "UpdateOutpost" || m[n-2] != "DeleteApplication nas-setup" || m[n-1] != "DeleteProxyProvider 11" {
		t.Fatalf("rollback order = %v", m[n-3:])
	}
}

func existingSetup(t *testing.T) (*fakeAK, ProviderSettings, ApplicationRecord) {
	f := newFakeAK(t)
	settings := ProviderSettings{Name: "NAS Setup", Mode: "forward_single", ExternalHost: "https://old.local/setup/",
		InternalHost: "http://127.0.0.1:8980", PropertyMappings: []PK{spk("old-mapping")},
		AuthenticationFlow: spk("old-auth"), AuthorizationFlow: spk("old-authorization"), InvalidationFlow: spk("old-invalidation")}
	f.providers = []ProviderRecord{providerRecord(t, pk(11), settings)}
	provider := pk(4)
	app := ApplicationRecord{Name: "NAS Setup", Slug: "nas-setup", Provider: &provider, MetaDescription: "Old description",
		MetaPublisher: "Old publisher", MetaLaunchURL: "https://old.local/setup/", OpenInNewTab: true}
	f.apps = []ApplicationRecord{app}
	return f, settings, app
}

func TestSetupOutpostFailureRestoresExistingApplicationAndProvider(t *testing.T) {
	f, settings, app := existingSetup(t)
	f.fail = failOnce("UpdateOutpost", syncErr("injected outpost failure"))
	_, err := EnsureSetupLauncher(f, testHost)
	wantError(t, err, "injected outpost failure")
	if !reflect.DeepEqual(f.apps[0], app) {
		t.Fatalf("application not restored: %+v", f.apps[0])
	}
	if got := must(f.providers[0].Settings()); !reflect.DeepEqual(got, settings) {
		t.Fatalf("provider not restored: %+v", got)
	}
	if len(f.outposts[0].Providers) != 0 {
		t.Fatalf("outpost = %+v", f.outposts[0])
	}
}

func TestRollbackFailureIsReportedAsIncomplete(t *testing.T) {
	f := newFakeAK(t)
	applyFailure := syncErr("injected application failure")
	f.fail = func(op, _ string) error {
		switch op {
		case "CreateApplication":
			return applyFailure
		case "DeleteProxyProvider":
			return syncErr("injected rollback failure")
		}
		return nil
	}
	_, err := EnsureSetupLauncher(f, testHost)
	wantError(t, err, "rollback incomplete")
	if unwrap, ok := err.(interface{ Unwrap() error }); !ok || unwrap.Unwrap() != applyFailure {
		t.Fatalf("cause = %v", err)
	}
}

func TestPortalOutpostFailureRestoresConfigApplicationAndProvider(t *testing.T) {
	f, settings, app := existingSetup(t)
	settings.Name, settings.ExternalHost = "NAS Portal", "https://old.local"
	f.providers = []ProviderRecord{providerRecord(t, pk(11), settings)}
	app.Name, app.Slug, app.MetaDescription, app.MetaPublisher, app.OpenInNewTab = "NAS Portal", "nas-portal", "", "", false
	app.MetaLaunchURL = "https://old.local"
	f.apps = []ApplicationRecord{app}
	oldConfig := OutpostConfig{"existing": rawString("value"), "authentik_host": rawString("https://old.local/identity/")}
	f.outposts[0].Providers, f.outposts[0].Config = []PK{pk(4)}, oldConfig
	f.fail = failOnce("UpdateOutpost", syncErr("injected portal outpost failure"))
	_, err := EnsurePortalProxy(f, testHost, "/identity")
	wantError(t, err, "injected portal outpost failure")
	if !reflect.DeepEqual(f.apps[0], app) {
		t.Fatalf("application = %+v", f.apps[0])
	}
	if got := must(f.providers[0].Settings()); !reflect.DeepEqual(got, settings) {
		t.Fatalf("provider = %+v", got)
	}
	if !reflect.DeepEqual(f.outposts[0].Providers, []PK{pk(4)}) || !configEqual(f.outposts[0].Config, oldConfig) {
		t.Fatalf("outpost = %+v", f.outposts[0])
	}
}

func TestCockpitApplicationFailureRemovesNewProvider(t *testing.T) {
	f := newFakeAK(t)
	f.fail = failOps(map[string]error{"CreateApplication": syncErr("injected cockpit application failure")})
	_, err := EnsureCockpitLauncher(f, testHost)
	wantError(t, err, "injected cockpit application failure")
	if len(f.providers) != 0 {
		t.Fatalf("providers = %v", f.providers)
	}
}

// The blueprint of the appliance pages makes the Cockpit entry too, with the
// policy that shows it to administrators only.
func TestAnApplicationThatABlueprintMadeMeanwhileIsKept(t *testing.T) {
	made := ApplicationRecord{Slug: "nas-cockpit", Name: "NAS Cockpit"}
	for name, outpostError := range map[string]error{"completes": nil, "is rolled back": syncErr("injected outpost failure")} {
		t.Run(name, func(t *testing.T) {
			f := newFakeAK(t)
			f.fail = func(op, _ string) error {
				switch op {
				case "CreateApplication":
					f.apps = append(f.apps, made)
					return &SyncError{Status: 400, Msg: "slug already exists"}
				case "UpdateOutpost":
					return outpostError
				}
				return nil
			}
			_, err := EnsureCockpitLauncher(f, testHost)
			if (err != nil) != (outpostError != nil) || len(f.apps) != 1 || len(f.called("DeleteApplication")) != 0 {
				t.Fatalf("%v, apps %+v, %v", err, f.apps, f.calls)
			}
			if linked := f.apps[0].Provider != nil; linked != (outpostError == nil) {
				t.Fatalf("provider = %v", f.apps[0].Provider)
			}
		})
	}
	f := newFakeAK(t)
	f.fail = failOps(map[string]error{"CreateApplication": &SyncError{Status: 400, Msg: "refused"}})
	_, err := EnsureCockpitLauncher(f, testHost)
	wantError(t, err, "refused")
	if len(f.providers) != 0 {
		t.Fatalf("providers = %v", f.providers)
	}
}

func TestLostProviderPostResponseRemovesDiscoveredProvider(t *testing.T) {
	f := newFakeAK(t)
	f.failAfter = failOnce("CreateProxyProvider", syncErr("lost provider POST response"))
	_, err := EnsureSetupLauncher(f, testHost)
	wantError(t, err, "lost provider POST response")
	if len(f.providers) != 0 || len(f.apps) != 0 {
		t.Fatalf("providers=%v apps=%v", f.providers, f.apps)
	}
}

func TestLostApplicationPostResponseRemovesDiscoveredApplicationAndProvider(t *testing.T) {
	f := newFakeAK(t)
	f.failAfter = failOnce("CreateApplication", syncErr("lost application POST response"))
	_, err := EnsureSetupLauncher(f, testHost)
	wantError(t, err, "lost application POST response")
	if len(f.providers) != 0 || len(f.apps) != 0 {
		t.Fatalf("providers=%v apps=%v", f.providers, f.apps)
	}
	m := f.mutations()
	if m[len(m)-2] != "DeleteApplication nas-setup" || m[len(m)-1] != "DeleteProxyProvider 11" {
		t.Fatalf("rollback order = %v", m)
	}
}

func TestExistingProviderMissingRollbackFieldsIsRejectedBeforeMutation(t *testing.T) {
	f := newFakeAK(t)
	raw := `{"pk": 11, "name": "NAS Setup", "mode": "forward_single"}`
	f.providers = []ProviderRecord{must(decodeProvider([]byte(raw)))}
	_, err := EnsureSetupLauncher(f, testHost)
	wantError(t, err, "rollback fields are missing")
	if len(f.mutations()) != 0 {
		t.Fatalf("mutations = %v", f.mutations())
	}
}

func TestIdempotentReconciliationDoesNotTouchTheOutpostTwice(t *testing.T) {
	f := newFakeAK(t)
	_, err := EnsureCockpitLauncher(f, testHost)
	noError(t, err)
	before := len(f.called("UpdateOutpost"))
	_, err = EnsureCockpitLauncher(f, testHost)
	noError(t, err)
	if len(f.called("UpdateOutpost")) != before || len(f.providers) != 1 {
		t.Fatalf("second run changed the outpost or duplicated the provider: %v", f.calls)
	}
}
