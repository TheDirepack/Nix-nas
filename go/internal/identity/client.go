package identity

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/identityplan"
	"github.com/TheDirepack/Nix-nas/go/internal/identityrule"
	"github.com/TheDirepack/Nix-nas/go/internal/secret"
)

// AuthentikClient is the HTTP implementation of Authentik.
type AuthentikClient struct {
	base identityrule.Endpoint
	auth credential
	http *httpDoer
}

// NewAuthentikClient builds a client for base authenticated with token.
func NewAuthentikClient(base identityrule.Endpoint, token secret.APIToken) *AuthentikClient {
	return &AuthentikClient{base: base, auth: credential{header: "Authorization", scheme: "Bearer ", token: token}, http: newHTTPDoer()}
}

// get reads. It is the only path to Authentik that needs no approval.
func (c *AuthentikClient) get(path string) (json.RawMessage, error) {
	return c.http.JSON(c.base, "/api/v3/"+path, http.MethodGet, nil, c.auth)
}

// write sends a mutating request. Only a target taken from an approval
// reaches it.
func (c *AuthentikClient) write(target identityplan.Target, path, method string, body any) (json.RawMessage, error) {
	if target.Kind() == identityplan.NoKind {
		return nil, errNoApproval
	}
	return c.http.JSON(c.base, "/api/v3/"+path, method, body, c.auth)
}

const maxPages = 1000

type listPage struct {
	Results    []json.RawMessage `json:"results"`
	Pagination struct {
		Next int `json:"next"`
	} `json:"pagination"`
}

// list reads every page. Page numbers must count up, and the request never
// follows a URL that Authentik returned.
func (c *AuthentikClient) list(path string) ([]json.RawMessage, error) {
	separator := "?"
	if strings.Contains(path, "?") {
		separator = "&"
	}
	var output []json.RawMessage
	for page := 1; page <= maxPages; {
		raw, err := c.get(path + separator + "page_size=100&page=" + strconv.Itoa(page))
		if err != nil {
			return nil, err
		}
		var reply listPage
		if err := decodeLenient(raw, &reply); err != nil || reply.Results == nil {
			return nil, syncErr("Authentik endpoint %s did not return a result list", path)
		}
		output = append(output, reply.Results...)
		next := reply.Pagination.Next
		if next == 0 {
			return output, nil
		}
		if next != page+1 {
			return nil, syncErr("Authentik returned a pagination loop for %s", path)
		}
		page = next
	}
	return nil, syncErr("Authentik returned too many pages for %s", path)
}

func decodeAll[T any](raw []json.RawMessage, what string) ([]T, error) {
	out := make([]T, 0, len(raw))
	for _, item := range raw {
		var value T
		if err := decodeLenient(item, &value); err != nil {
			return nil, syncErrFrom(err, "Authentik returned an invalid %s: %s", what, err)
		}
		out = append(out, value)
	}
	return out, nil
}

func listTyped[T any](c *AuthentikClient, path, what string) ([]T, error) {
	raw, err := c.list(path)
	if err != nil {
		return nil, err
	}
	return decodeAll[T](raw, what)
}

func (c *AuthentikClient) send(target identityplan.Target, path, method string, body any) error {
	_, err := c.write(target, path, method, body)
	return err
}

// Users lists every user with group memberships.
func (c *AuthentikClient) Users() ([]UserRecord, error) {
	raw, err := c.list("core/users/?include_groups=true")
	if err != nil {
		return nil, err
	}
	return decodeUserList(raw)
}

func decodeUserList(raw []json.RawMessage) ([]UserRecord, error) {
	out := make([]UserRecord, 0, len(raw))
	for _, item := range raw {
		user, err := decodeUser(item)
		if err != nil {
			return nil, err
		}
		out = append(out, user)
	}
	return out, nil
}

// Groups lists every group with members.
func (c *AuthentikClient) Groups() ([]GroupRecord, error) {
	raw, err := c.list("core/groups/?include_users=true")
	if err != nil {
		return nil, err
	}
	out := make([]GroupRecord, 0, len(raw))
	for _, item := range raw {
		group, err := decodeGroup(item)
		if err != nil {
			return nil, err
		}
		out = append(out, group)
	}
	return out, nil
}

// CreateGroup creates the approved group with the approved superuser flag.
func (c *AuthentikClient) CreateGroup(ap *identityplan.Approval) error {
	target, err := take(ap, identityplan.CreateGroup)
	if err != nil {
		return err
	}
	return c.send(target, "core/groups/", http.MethodPost, struct {
		Name        string   `json:"name"`
		IsSuperuser bool     `json:"is_superuser"`
		Attributes  struct{} `json:"attributes"`
	}{Name: target.Subject(), IsSuperuser: target.Flag()})
}

// SetGroupSuperuser changes the superuser flag of the approved group.
func (c *AuthentikClient) SetGroupSuperuser(ap *identityplan.Approval) error {
	target, err := take(ap, identityplan.SetSuperuser)
	if err != nil {
		return err
	}
	return c.send(target, "core/groups/"+target.Ref()+"/", http.MethodPatch, struct {
		IsSuperuser bool `json:"is_superuser"`
	}{target.Flag()})
}

// AddGroupUser adds the approved user to the approved group.
func (c *AuthentikClient) AddGroupUser(ap *identityplan.Approval) error {
	target, err := take(ap, identityplan.AddGroupUser)
	if err != nil {
		return err
	}
	user, err := numericKey(target.Second())
	if err != nil {
		return err
	}
	return c.send(target, "core/groups/"+target.Ref()+"/add_user/", http.MethodPost, struct {
		PK int64 `json:"pk"`
	}{user})
}

// SetCapability gives the approved user the approved capability, or takes it
// away.
func (c *AuthentikClient) SetCapability(ap *identityplan.Approval, grant bool) error {
	kind, verb := identityplan.RevokeCapability, "remove_user"
	if grant {
		kind, verb = identityplan.GrantCapability, "add_user"
	}
	target, err := take(ap, kind)
	if err != nil {
		return err
	}
	user, err := numericKey(target.Second())
	if err != nil {
		return err
	}
	return c.send(target, "core/groups/"+target.Ref()+"/"+verb+"/", http.MethodPost, struct {
		PK int64 `json:"pk"`
	}{user})
}

// Flows lists flows.
func (c *AuthentikClient) Flows() ([]FlowRecord, error) {
	return listTyped[FlowRecord](c, "flows/instances/", "flow")
}

// ScopeMappings lists scope property mappings.
func (c *AuthentikClient) ScopeMappings() ([]ScopeMappingRecord, error) {
	return listTyped[ScopeMappingRecord](c, "propertymappings/provider/scope/", "scope mapping")
}

// ProxyProviders lists proxy providers.
func (c *AuthentikClient) ProxyProviders() ([]ProviderRecord, error) {
	raw, err := c.list("providers/proxy/")
	if err != nil {
		return nil, err
	}
	out := make([]ProviderRecord, 0, len(raw))
	for _, item := range raw {
		provider, err := decodeProvider(item)
		if err != nil {
			return nil, err
		}
		out = append(out, provider)
	}
	return out, nil
}

// CreateProxyProvider creates the approved provider and returns its key.
func (c *AuthentikClient) CreateProxyProvider(ap *identityplan.Approval, settings ProviderSettings) (PK, error) {
	target, err := take(ap, identityplan.CreateProvider)
	if err == nil && settings.Name != target.Subject() {
		err = errMismatch
	}
	if err != nil {
		return PK{}, err
	}
	raw, err := c.write(target, "providers/proxy/", http.MethodPost, settings)
	if err != nil {
		return PK{}, err
	}
	var created struct {
		PK PK `json:"pk"`
	}
	if err := decodeLenient(raw, &created); err != nil || created.PK.IsZero() {
		return PK{}, syncErr("Authentik %s provider has no primary key", settings.Name)
	}
	return created.PK, nil
}

// UpdateProxyProvider patches the approved provider.
func (c *AuthentikClient) UpdateProxyProvider(ap *identityplan.Approval, settings ProviderSettings) error {
	target, err := take(ap, identityplan.UpdateProvider)
	if err == nil && settings.Name != target.Subject() {
		err = errMismatch
	}
	if err != nil {
		return err
	}
	return c.send(target, "providers/proxy/"+target.Ref()+"/", http.MethodPatch, settings)
}

// DeleteProxyProvider deletes the approved provider.
func (c *AuthentikClient) DeleteProxyProvider(ap *identityplan.Approval) error {
	target, err := take(ap, identityplan.DeleteProvider)
	if err != nil {
		return err
	}
	return c.send(target, "providers/proxy/"+target.Ref()+"/", http.MethodDelete, nil)
}

// Applications lists applications.
func (c *AuthentikClient) Applications() ([]ApplicationRecord, error) {
	return listTyped[ApplicationRecord](c, "core/applications/", "application")
}

// ApplicationPresent asks, as a superuser, whether the slug exists regardless
// of policy bindings.
func (c *AuthentikClient) ApplicationPresent(slug string) (bool, error) {
	apps, err := listTyped[ApplicationRecord](c, "core/applications/?superuser_full_list=true&slug="+url.QueryEscape(slug), "application")
	if err != nil {
		return false, err
	}
	for _, app := range apps {
		if app.Slug == slug {
			return true, nil
		}
	}
	return false, nil
}

// CreateApplication creates the approved application.
func (c *AuthentikClient) CreateApplication(ap *identityplan.Approval, settings ApplicationSettings) error {
	target, err := take(ap, identityplan.CreateApplication)
	if err == nil && settings.Slug != target.Subject() {
		err = errMismatch
	}
	if err != nil {
		return err
	}
	return c.send(target, "core/applications/", http.MethodPost, settings)
}

// UpdateApplication patches the approved application.
func (c *AuthentikClient) UpdateApplication(ap *identityplan.Approval, settings ApplicationSettings) error {
	target, err := take(ap, identityplan.UpdateApplication)
	if err == nil && settings.Slug != target.Subject() {
		err = errMismatch
	}
	if err != nil {
		return err
	}
	return c.send(target, "core/applications/"+url.PathEscape(target.Subject())+"/", http.MethodPatch, settings)
}

// DeleteApplication deletes the approved application.
func (c *AuthentikClient) DeleteApplication(ap *identityplan.Approval) error {
	target, err := take(ap, identityplan.DeleteApplication)
	if err != nil {
		return err
	}
	return c.send(target, "core/applications/"+url.PathEscape(target.Subject())+"/", http.MethodDelete, nil)
}

// Outposts lists outposts.
func (c *AuthentikClient) Outposts() ([]OutpostRecord, error) {
	return listTyped[OutpostRecord](c, "outposts/instances/", "outpost")
}

// UpdateOutpost patches the approved outpost.
func (c *AuthentikClient) UpdateOutpost(ap *identityplan.Approval, update OutpostUpdate) error {
	target, err := take(ap, identityplan.UpdateOutpost)
	if err != nil {
		return err
	}
	return c.send(target, "outposts/instances/"+target.Ref()+"/", http.MethodPatch, update)
}

// FindUser looks one user up by exact username.
func (c *AuthentikClient) FindUser(username string) (*UserRecord, error) {
	raw, err := c.list("core/users/?username=" + url.QueryEscape(username))
	if err != nil {
		return nil, err
	}
	users, err := decodeUserList(raw)
	if err != nil {
		return nil, err
	}
	for i := range users {
		if users[i].Username == username {
			return &users[i], nil
		}
	}
	return nil, nil
}

// CreateServiceAccount creates the approved service account and returns its user key.
func (c *AuthentikClient) CreateServiceAccount(ap *identityplan.Approval) (int64, error) {
	target, err := take(ap, identityplan.CreateServiceAccount)
	if err != nil {
		return 0, err
	}
	raw, err := c.write(target, "core/users/service_account/", http.MethodPost, struct {
		Name        string `json:"name"`
		CreateGroup bool   `json:"create_group"`
		Expiring    bool   `json:"expiring"`
	}{Name: target.Subject()})
	if err != nil {
		return 0, err
	}
	var created struct {
		UserPK *int64 `json:"user_pk"`
	}
	if err := decodeLenient(raw, &created); err != nil || created.UserPK == nil {
		return 0, syncErr("Authentik automation service account has no numeric primary key")
	}
	return *created.UserPK, nil
}

// FindRole looks one role up by exact name.
func (c *AuthentikClient) FindRole(name string) (*RoleRecord, error) {
	roles, err := listTyped[RoleRecord](c, "rbac/roles/?name="+url.QueryEscape(name), "role")
	if err != nil {
		return nil, err
	}
	for i := range roles {
		if roles[i].Name == name {
			return &roles[i], nil
		}
	}
	return nil, nil
}

// AddRoleUser grants the approved role to the approved user.
func (c *AuthentikClient) AddRoleUser(ap *identityplan.Approval) error {
	target, err := take(ap, identityplan.AddRoleUser)
	if err != nil {
		return err
	}
	user, err := numericKey(target.Second())
	if err != nil {
		return err
	}
	return c.send(target, "rbac/roles/"+target.Ref()+"/add_user/", http.MethodPost, struct {
		PK int64 `json:"pk"`
	}{user})
}

// OutpostTokenKey reads the key of the embedded outpost token.
func (c *AuthentikClient) OutpostTokenKey(outpost PK) (secret.APIToken, error) {
	raw, err := c.get("core/tokens/" + "ak-outpost-" + outpost.String() + "-api" + "/view_key/")
	if err != nil {
		return secret.APIToken{}, err
	}
	var key struct {
		Key string `json:"key"`
	}
	if err := decodeLenient(raw, &key); err != nil {
		return secret.APIToken{}, syncErr("Authentik embedded outpost token key is unavailable")
	}
	token, err := secret.NewAPIToken(secret.FromBytes([]byte(key.Key)), "outpost token")
	if err != nil {
		return secret.APIToken{}, syncErr("Authentik embedded outpost token key is unavailable")
	}
	return token, nil
}

// FindToken looks one token up by exact identifier.
func (c *AuthentikClient) FindToken(identifier string) (*TokenRecord, error) {
	tokens, err := listTyped[TokenRecord](c, "core/tokens/?identifier="+url.QueryEscape(identifier), "token")
	if err != nil {
		return nil, err
	}
	for i := range tokens {
		if tokens[i].Identifier == identifier {
			return &tokens[i], nil
		}
	}
	return nil, nil
}

// CreateToken creates the approved API token for the approved user.
func (c *AuthentikClient) CreateToken(ap *identityplan.Approval, description string) error {
	target, err := take(ap, identityplan.CreateToken)
	if err != nil {
		return err
	}
	user, err := numericKey(target.Second())
	if err != nil {
		return err
	}
	return c.send(target, "core/tokens/", http.MethodPost, TokenSettings{Identifier: target.Subject(), Intent: "api",
		User: user, Description: description})
}

// sendSecret sends {"field": value}, the only bodies that carry a credential.
func (c *AuthentikClient) sendSecret(target identityplan.Target, path, field string, value secret.Secret) error {
	body := secret.NewBuilder()
	defer body.Wipe()
	body.Literal(`{"` + field + `":`)
	if err := body.JSONString(value); err != nil {
		return syncErr("Unable to encode the %s", field)
	}
	body.Literal("}")
	payload := body.Payload()
	defer payload.Destroy()
	return c.send(target, path, http.MethodPost, payload)
}

// SetTokenKey sets the secret value of the approved token.
func (c *AuthentikClient) SetTokenKey(ap *identityplan.Approval, key secret.APIToken) error {
	target, err := take(ap, identityplan.SetTokenKey)
	if err != nil {
		return err
	}
	return c.sendSecret(target, "core/tokens/"+url.PathEscape(target.Subject())+"/set_key/", "key", key.Secret())
}

// CreateUser creates the approved account.
func (c *AuthentikClient) CreateUser(ap *identityplan.Approval, user NewUser) (UserRecord, error) {
	target, err := take(ap, identityplan.CreateUser)
	if err == nil && user.Username != target.Subject() {
		err = errMismatch
	}
	if err != nil {
		return UserRecord{}, err
	}
	raw, err := c.write(target, "core/users/", http.MethodPost, user)
	if err != nil {
		return UserRecord{}, err
	}
	created, err := decodeUser(raw)
	if err != nil {
		return UserRecord{}, syncErr("Authentik did not return the created user %s", user.Username)
	}
	return created, nil
}

// UpdateUser patches the approved account.
func (c *AuthentikClient) UpdateUser(ap *identityplan.Approval, patch UserPatch) error {
	target, err := take(ap, identityplan.UpdateUser)
	if err != nil {
		return err
	}
	return c.send(target, "core/users/"+target.Ref()+"/", http.MethodPatch, patch)
}

// SetPassword sets the password of the approved account.
func (c *AuthentikClient) SetPassword(ap *identityplan.Approval, password secret.Secret) error {
	target, err := take(ap, identityplan.SetPassword)
	if err != nil {
		return err
	}
	return c.sendSecret(target, "core/users/"+target.Ref()+"/set_password/", "password", password)
}

// DeleteUser deletes the approved account.
func (c *AuthentikClient) DeleteUser(ap *identityplan.Approval) error {
	target, err := take(ap, identityplan.DeleteUser)
	if err != nil {
		return err
	}
	return c.send(target, "core/users/"+target.Ref()+"/", http.MethodDelete, nil)
}

var (
	errNoApproval = syncErr("Refusing a request without an approval")
	errMismatch   = syncErr("Refusing a request that differs from its approval")
)

// take spends an approval for one request of the given kind.
func take(ap *identityplan.Approval, kind identityplan.Kind) (identityplan.Target, error) {
	target, ok := ap.Take(kind)
	if !ok {
		return identityplan.Target{}, errNoApproval
	}
	return target, nil
}

// numericKey reads the decimal key of an approved user.
func numericKey(key string) (int64, error) {
	n, err := strconv.ParseInt(key, 10, 64)
	if err != nil {
		return 0, errMismatch
	}
	return n, nil
}
