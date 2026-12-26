package identity

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/identityplan"
	"github.com/TheDirepack/Nix-nas/go/internal/identityrule"
	"github.com/TheDirepack/Nix-nas/go/internal/secret"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

var diagnostics []string

func TestMain(m *testing.M) {
	logWrite = func(message string) error { diagnostics = append(diagnostics, message); return nil }
	os.Exit(m.Run())
}

type sleepRecord struct{ durations []time.Duration }

// noSleep replaces the sleep seam and records requested durations.
func noSleep(t testing.TB) *sleepRecord {
	t.Helper()
	record := &sleepRecord{}
	previous := sleep
	sleep = func(d time.Duration) { record.durations = append(record.durations, d) }
	t.Cleanup(func() { sleep = previous })
	return record
}

func withAbsentAuthority(t testing.TB) {
	t.Helper()
	t.Setenv("NAS_V2_EFFECTIVE", filepath.Join(t.TempDir(), "effective.json"))
	os.Unsetenv("NAS_V2_SYNCTHING_SERVICE")
	os.Unsetenv("NAS_V2_SYNCTHING_CAPABILITY")
}

func wantError(t testing.TB, err error, substr string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error containing %q, got nil", substr)
	}
	if !strings.Contains(err.Error(), substr) {
		t.Fatalf("error %q does not contain %q", err, substr)
	}
}

func noError(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func writeFile(t testing.TB, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func readFileString(t testing.TB, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	noError(t, err)
	return string(data)
}

func asJSON(t testing.TB, value any) string {
	t.Helper()
	encoded, err := json.Marshal(value)
	noError(t, err)
	return string(encoded)
}

// wantJSON compares value with a JSON document irrespective of whitespace and key order.
func wantJSON(t testing.TB, value any, want string) {
	t.Helper()
	var wantValue any
	if err := json.Unmarshal([]byte(want), &wantValue); err != nil {
		t.Fatalf("bad expectation %q: %v", want, err)
	}
	got, _ := json.Marshal(value)
	expected, _ := json.Marshal(wantValue)
	if canonicalJSON(got) != canonicalJSON(expected) {
		t.Fatalf("got  %s\nwant %s", got, expected)
	}
}

func abs(t testing.TB, path string) syspath.Abs {
	t.Helper()
	value, err := syspath.NewAbs(path)
	noError(t, err)
	return value
}

func must[T any](value T, err error) T {
	if err != nil {
		panic(err)
	}
	return value
}

func endpoint(raw string) identityrule.Endpoint {
	value, ok := identityrule.ParseEndpoint(raw)
	if !ok {
		panic("invalid endpoint " + raw)
	}
	return value
}

func apiToken(text string) secret.APIToken {
	return must(secret.NewAPIToken(secret.FromBytes([]byte(text)), "token"))
}

// secretText reads a secret the only way the package allows: as a request body.
func secretText(holder secret.Holder) string {
	request := must(secret.Exact(holder).Request(context.Background(), "POST", "http://127.0.0.1"))
	return string(must(io.ReadAll(request.Body)))
}

func pk(n int64) PK { return NewPKInt(n) }

func spk(s string) PK {
	value, err := NewPKString(s)
	if err != nil {
		panic(err)
	}
	return value
}

func group(name string) GroupName {
	value, err := NewGroupName(name)
	if err != nil {
		panic(err)
	}
	return value
}

func uname(name string) Username {
	value, err := NewUsername(name)
	if err != nil {
		panic(err)
	}
	return value
}

func devID(id string) DeviceID {
	value, err := NewDeviceID(id)
	if err != nil {
		panic(err)
	}
	return value
}

func attrs(t testing.TB, raw string) Attributes {
	t.Helper()
	var out Attributes
	noError(t, json.Unmarshal([]byte(raw), &out))
	if out == nil {
		out = Attributes{}
	}
	return out
}

// fakeAK is an in-memory typed Authentik. Hooks inject failures: fail is
// consulted before an operation's effect; failAfter after it (a lost
// response).
type fakeAK struct {
	t                *testing.T
	users            []UserRecord
	groups           []GroupRecord
	flows            []FlowRecord
	mappings         []ScopeMappingRecord
	providers        []ProviderRecord
	apps             []ApplicationRecord
	outposts         []OutpostRecord
	roles            []RoleRecord
	tokens           map[string]TokenRecord
	calls            []string
	nextPK           int64
	fail             func(op string, arg string) error
	failAfter        func(op string, arg string) error
	ignore           func(op string, arg string) bool
	afterOp          func(op string, arg string)
	serviceAccountPK int64
	outpostKey       string
}

const (
	defaultFlows = `[{"pk": "authentication", "slug": "default-authentication-flow"},
		{"pk": "authorization", "slug": "default-provider-authorization-implicit-consent"},
		{"pk": "invalidation", "slug": "default-invalidation-flow"}]`
	defaultMappings = `[{"scope_name": "openid", "pk": "mapping-openid"}, {"scope_name": "email", "pk": "mapping-email"},
		{"scope_name": "profile", "pk": "mapping-profile"}, {"scope_name": "entitlements", "pk": "mapping-entitlements"},
		{"scope_name": "ak_proxy", "pk": "mapping-proxy"}]`
)

func newFakeAK(t *testing.T) *fakeAK {
	f := &fakeAK{t: t, tokens: map[string]TokenRecord{}, nextPK: 11, serviceAccountPK: 42, outpostKey: "outpost-secret-key-value"}
	noError(t, json.Unmarshal([]byte(defaultFlows), &f.flows))
	noError(t, json.Unmarshal([]byte(defaultMappings), &f.mappings))
	managed := embeddedOutpostManaged
	f.outposts = []OutpostRecord{{PK: pk(7), Managed: &managed, Providers: []PK{}, Config: OutpostConfig{}}}
	return f
}

// taken spends an approval the way the real client does, and fails the test
// for a request that has none.
func taken(t testing.TB, ap *identityplan.Approval, kind identityplan.Kind) identityplan.Target {
	t.Helper()
	target, ok := ap.Take(kind)
	if !ok {
		t.Fatalf("a request of kind %d was sent without a fresh approval", kind)
	}
	return target
}

func keyNumber(t testing.TB, key string) int64 {
	t.Helper()
	n, err := strconv.ParseInt(key, 10, 64)
	noError(t, err)
	return n
}

func (f *fakeAK) hook(op string, arg any) (skip bool, after func() error, err error) {
	text := fmt.Sprint(arg)
	f.calls = append(f.calls, op+" "+text)
	if f.fail != nil {
		if err := f.fail(op, text); err != nil {
			return false, nil, err
		}
	}
	if f.ignore != nil && f.ignore(op, text) {
		skip = true
	}
	return skip, func() error {
		if f.afterOp != nil {
			f.afterOp(op, text)
		}
		if f.failAfter != nil {
			return f.failAfter(op, text)
		}
		return nil
	}, nil
}

func (f *fakeAK) AdminEvents() ([]AdminEvent, error) { return nil, nil }

func (f *fakeAK) Users() ([]UserRecord, error) {
	f.calls = append(f.calls, "Users")
	return append([]UserRecord{}, f.users...), nil
}

func (f *fakeAK) Groups() ([]GroupRecord, error) {
	f.calls = append(f.calls, "Groups")
	out := make([]GroupRecord, len(f.groups))
	for i, g := range f.groups {
		g.Members = nil
		for _, u := range f.users {
			if slices.Contains(u.GroupPKs, g.PK) {
				g.Members = append(g.Members, MemberRecord{PK: u.PK})
			}
		}
		out[i] = g
	}
	return out, nil
}

func (f *fakeAK) CreateGroup(ap *identityplan.Approval) error {
	target := taken(f.t, ap, identityplan.CreateGroup)
	name, superuser := group(target.Subject()), target.Flag()
	_, after, err := f.hook("CreateGroup", name)
	if err != nil {
		return err
	}
	f.groups = append(f.groups, GroupRecord{PK: spk(name.String()), Name: name, Superuser: superuser})
	return after()
}

func (f *fakeAK) SetGroupSuperuser(ap *identityplan.Approval) error {
	target := taken(f.t, ap, identityplan.SetSuperuser)
	group, superuser := target.Ref(), target.Flag()
	_, after, err := f.hook("SetGroupSuperuser", fmt.Sprintf("%s %v", group, superuser))
	if err != nil {
		return err
	}
	for i := range f.groups {
		if f.groups[i].PK.String() == group {
			f.groups[i].Superuser = superuser
		}
	}
	return after()
}

func (f *fakeAK) AddGroupUser(ap *identityplan.Approval) error {
	target := taken(f.t, ap, identityplan.AddGroupUser)
	user := keyNumber(f.t, target.Second())
	_, after, err := f.hook("AddGroupUser", fmt.Sprintf("%s %d", target.Ref(), user))
	if err != nil {
		return err
	}
	for i := range f.users {
		if n, _ := f.users[i].PK.Int(); n == user {
			for _, g := range f.groups {
				if g.PK.String() == target.Ref() {
					f.users[i].GroupPKs = append(f.users[i].GroupPKs, g.PK)
				}
			}
		}
	}
	return after()
}

func (f *fakeAK) SetCapability(ap *identityplan.Approval, grant bool) error {
	kind := identityplan.RevokeCapability
	if grant {
		kind = identityplan.GrantCapability
	}
	target := taken(f.t, ap, kind)
	_, after, err := f.hook("SetCapability", fmt.Sprintf("%s %s %v", target.Subject(), target.Second(), grant))
	if err != nil {
		return err
	}
	return after()
}

func (f *fakeAK) Flows() ([]FlowRecord, error) { return f.flows, nil }

func (f *fakeAK) ScopeMappings() ([]ScopeMappingRecord, error) { return f.mappings, nil }

func (f *fakeAK) ProxyProviders() ([]ProviderRecord, error) {
	f.calls = append(f.calls, "ProxyProviders")
	return append([]ProviderRecord{}, f.providers...), nil
}

func providerRecord(t testing.TB, pk PK, settings ProviderSettings) ProviderRecord {
	raw, err := json.Marshal(struct {
		PK PK `json:"pk"`
		ProviderSettings
	}{pk, settings})
	noError(t, err)
	record, err := decodeProvider(raw)
	noError(t, err)
	return record
}

func (f *fakeAK) CreateProxyProvider(ap *identityplan.Approval, settings ProviderSettings) (PK, error) {
	taken(f.t, ap, identityplan.CreateProvider)
	_, after, err := f.hook("CreateProxyProvider", asJSON(f.t, settings))
	if err != nil {
		return PK{}, err
	}
	created := pk(f.nextPK)
	f.nextPK++
	f.providers = append(f.providers, providerRecord(f.t, created, settings))
	if err := after(); err != nil {
		return PK{}, err
	}
	return created, nil
}

func (f *fakeAK) UpdateProxyProvider(ap *identityplan.Approval, settings ProviderSettings) error {
	target := taken(f.t, ap, identityplan.UpdateProvider).Ref()
	_, after, err := f.hook("UpdateProxyProvider", fmt.Sprintf("%s %s", target, asJSON(f.t, settings)))
	if err != nil {
		return err
	}
	for i := range f.providers {
		if f.providers[i].PK.String() == target {
			f.providers[i] = providerRecord(f.t, f.providers[i].PK, settings)
		}
	}
	return after()
}

func (f *fakeAK) DeleteProxyProvider(ap *identityplan.Approval) error {
	target := taken(f.t, ap, identityplan.DeleteProvider).Ref()
	_, after, err := f.hook("DeleteProxyProvider", target)
	if err != nil {
		return err
	}
	kept := f.providers[:0:0]
	for _, p := range f.providers {
		if p.PK.String() != target {
			kept = append(kept, p)
		}
	}
	f.providers = kept
	return after()
}

func (f *fakeAK) Applications() ([]ApplicationRecord, error) {
	f.calls = append(f.calls, "Applications")
	return append([]ApplicationRecord{}, f.apps...), nil
}

func (f *fakeAK) ApplicationPresent(slug string) (bool, error) {
	for _, app := range f.apps {
		if app.Slug == slug {
			return true, nil
		}
	}
	return false, nil
}

func applicationRecord(s ApplicationSettings) ApplicationRecord {
	record := ApplicationRecord{Name: s.Name, Slug: s.Slug, Provider: s.Provider, MetaLaunchURL: s.MetaLaunchURL}
	if s.MetaDescription != nil {
		record.MetaDescription = *s.MetaDescription
	}
	if s.MetaPublisher != nil {
		record.MetaPublisher = *s.MetaPublisher
	}
	if s.OpenInNewTab != nil {
		record.OpenInNewTab = *s.OpenInNewTab
	}
	return record
}

func (f *fakeAK) CreateApplication(ap *identityplan.Approval, s ApplicationSettings) error {
	taken(f.t, ap, identityplan.CreateApplication)
	_, after, err := f.hook("CreateApplication", asJSON(f.t, s))
	if err != nil {
		return err
	}
	f.apps = append(f.apps, applicationRecord(s))
	return after()
}

func (f *fakeAK) UpdateApplication(ap *identityplan.Approval, s ApplicationSettings) error {
	slug := taken(f.t, ap, identityplan.UpdateApplication).Subject()
	_, after, err := f.hook("UpdateApplication", slug+" "+asJSON(f.t, s))
	if err != nil {
		return err
	}
	for i := range f.apps {
		if f.apps[i].Slug == slug {
			f.apps[i] = applicationRecord(s)
		}
	}
	return after()
}

func (f *fakeAK) DeleteApplication(ap *identityplan.Approval) error {
	slug := taken(f.t, ap, identityplan.DeleteApplication).Subject()
	_, after, err := f.hook("DeleteApplication", slug)
	if err != nil {
		return err
	}
	kept := f.apps[:0:0]
	for _, app := range f.apps {
		if app.Slug != slug {
			kept = append(kept, app)
		}
	}
	f.apps = kept
	return after()
}

func (f *fakeAK) Outposts() ([]OutpostRecord, error) {
	f.calls = append(f.calls, "Outposts")
	return append([]OutpostRecord{}, f.outposts...), nil
}

func (f *fakeAK) UpdateOutpost(ap *identityplan.Approval, update OutpostUpdate) error {
	target := taken(f.t, ap, identityplan.UpdateOutpost).Ref()
	_, after, err := f.hook("UpdateOutpost", fmt.Sprintf("%s %s", target, asJSON(f.t, update)))
	if err != nil {
		return err
	}
	for i := range f.outposts {
		if f.outposts[i].PK.String() == target {
			f.outposts[i].Providers = update.Providers
			if update.Config != nil {
				f.outposts[i].Config = *update.Config
			}
		}
	}
	return after()
}

func (f *fakeAK) FindUser(username string) (*UserRecord, error) {
	for i := range f.users {
		if f.users[i].Username == username {
			return &f.users[i], nil
		}
	}
	return nil, nil
}

func (f *fakeAK) CreateServiceAccount(ap *identityplan.Approval) (int64, error) {
	name := taken(f.t, ap, identityplan.CreateServiceAccount).Subject()
	_, after, err := f.hook("CreateServiceAccount", name)
	if err != nil {
		return 0, err
	}
	n := f.serviceAccountPK
	f.users = append(f.users, UserRecord{PK: pk(n), Username: name, Type: "service_account", Active: true})
	return n, after()
}

func (f *fakeAK) FindRole(name string) (*RoleRecord, error) {
	for i := range f.roles {
		if f.roles[i].Name == name {
			return &f.roles[i], nil
		}
	}
	return nil, nil
}

func (f *fakeAK) AddRoleUser(ap *identityplan.Approval) error {
	target := taken(f.t, ap, identityplan.AddRoleUser)
	_, after, err := f.hook("AddRoleUser", fmt.Sprintf("%s %d", target.Ref(), keyNumber(f.t, target.Second())))
	if err != nil {
		return err
	}
	return after()
}

func (f *fakeAK) OutpostTokenKey(outpost PK) (secret.APIToken, error) {
	f.calls = append(f.calls, "OutpostTokenKey "+outpost.String())
	return secret.NewAPIToken(secret.FromBytes([]byte(f.outpostKey)), "outpost token")
}

func (f *fakeAK) FindToken(identifier string) (*TokenRecord, error) {
	if token, ok := f.tokens[identifier]; ok {
		return &token, nil
	}
	return nil, nil
}

func (f *fakeAK) CreateToken(ap *identityplan.Approval, description string) error {
	target := taken(f.t, ap, identityplan.CreateToken)
	s := TokenSettings{Identifier: target.Subject(), Intent: "api", User: keyNumber(f.t, target.Second()), Description: description}
	_, after, err := f.hook("CreateToken", asJSON(f.t, s))
	if err != nil {
		return err
	}
	f.tokens[s.Identifier] = TokenRecord{Identifier: s.Identifier, Intent: s.Intent, User: pk(s.User)}
	return after()
}

func (f *fakeAK) SetTokenKey(ap *identityplan.Approval, key secret.APIToken) error {
	identifier := taken(f.t, ap, identityplan.SetTokenKey).Subject()
	_, after, err := f.hook("SetTokenKey", identifier)
	if err != nil {
		return err
	}
	return after()
}

func (f *fakeAK) CreateUser(ap *identityplan.Approval, u NewUser) (UserRecord, error) {
	taken(f.t, ap, identityplan.CreateUser)
	_, after, err := f.hook("CreateUser", u.Username)
	if err != nil {
		return UserRecord{}, err
	}
	record := UserRecord{PK: pk(f.nextPK), Username: u.Username, Name: u.Name, Email: u.Email, Active: u.IsActive,
		GroupPKs: u.Groups, Attributes: u.Attributes}
	f.nextPK++
	f.users = append(f.users, record)
	f.calls = append(f.calls, "CreateUserBody "+asJSON(f.t, u))
	return record, after()
}

func (f *fakeAK) UpdateUser(ap *identityplan.Approval, patch UserPatch) error {
	target := keyNumber(f.t, taken(f.t, ap, identityplan.UpdateUser).Ref())
	skip, after, err := f.hook("UpdateUser", fmt.Sprintf("%d %s", target, asJSON(f.t, patch)))
	if err != nil {
		return err
	}
	if !skip {
		for i := range f.users {
			if n, _ := f.users[i].PK.Int(); n != target {
				continue
			}
			if patch.Name != nil {
				f.users[i].Name = *patch.Name
			}
			if patch.Email != nil {
				f.users[i].Email = *patch.Email
			}
			if patch.IsActive != nil {
				f.users[i].Active = *patch.IsActive
			}
			if patch.Groups != nil {
				f.users[i].GroupPKs = *patch.Groups
			}
			if patch.Attributes != nil {
				f.users[i].Attributes = *patch.Attributes
			}
		}
	}
	return after()
}

func (f *fakeAK) SetPassword(ap *identityplan.Approval, password secret.Secret) error {
	target := keyNumber(f.t, taken(f.t, ap, identityplan.SetPassword).Ref())
	_, after, err := f.hook("SetPassword", target)
	if err != nil {
		return err
	}
	f.calls = append(f.calls, "PasswordValue "+secretText(password))
	return after()
}

func (f *fakeAK) DeleteUser(ap *identityplan.Approval) error {
	target := keyNumber(f.t, taken(f.t, ap, identityplan.DeleteUser).Ref())
	_, after, err := f.hook("DeleteUser", target)
	if err != nil {
		return err
	}
	kept := f.users[:0:0]
	for _, u := range f.users {
		if n, _ := u.PK.Int(); n != target {
			kept = append(kept, u)
		}
	}
	f.users = kept
	return after()
}

func (f *fakeAK) called(prefix string) []string {
	var out []string
	for _, c := range f.calls {
		if strings.HasPrefix(c, prefix) {
			out = append(out, c)
		}
	}
	return out
}

func (f *fakeAK) mutations() []string {
	var out []string
	for _, c := range f.calls {
		for _, prefix := range []string{"Create", "Update", "Delete", "Set", "Add"} {
			if strings.HasPrefix(c, prefix) && !strings.HasPrefix(c, "CreateUserBody") {
				out = append(out, c)
			}
		}
	}
	return out
}
