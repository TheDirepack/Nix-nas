package identity

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"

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

func (c *AuthentikClient) call(path, method string, body any) (json.RawMessage, error) {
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
		raw, err := c.call(path+separator+"page_size=100&page="+strconv.Itoa(page), http.MethodGet, nil)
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

func (c *AuthentikClient) send(path, method string, body any) error {
	_, err := c.call(path, method, body)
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

// CreateGroup creates a group.
func (c *AuthentikClient) CreateGroup(name GroupName, superuser bool) error {
	return c.send("core/groups/", http.MethodPost, struct {
		Name        GroupName `json:"name"`
		IsSuperuser bool      `json:"is_superuser"`
		Attributes  struct{}  `json:"attributes"`
	}{Name: name, IsSuperuser: superuser})
}

// SetGroupSuperuser changes the superuser flag of a group.
func (c *AuthentikClient) SetGroupSuperuser(group PK, superuser bool) error {
	return c.send("core/groups/"+group.String()+"/", http.MethodPatch, struct {
		IsSuperuser bool `json:"is_superuser"`
	}{superuser})
}

// AddGroupUser adds a user to a group.
func (c *AuthentikClient) AddGroupUser(group PK, user int64) error {
	return c.send("core/groups/"+group.String()+"/add_user/", http.MethodPost, struct {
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

// CreateProxyProvider creates a provider and returns its key.
func (c *AuthentikClient) CreateProxyProvider(settings ProviderSettings) (PK, error) {
	raw, err := c.call("providers/proxy/", http.MethodPost, settings)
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

// UpdateProxyProvider patches a provider.
func (c *AuthentikClient) UpdateProxyProvider(pk PK, settings ProviderSettings) error {
	return c.send("providers/proxy/"+pk.String()+"/", http.MethodPatch, settings)
}

// DeleteProxyProvider deletes a provider.
func (c *AuthentikClient) DeleteProxyProvider(pk PK) error {
	return c.send("providers/proxy/"+pk.String()+"/", http.MethodDelete, nil)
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

// CreateApplication creates an application.
func (c *AuthentikClient) CreateApplication(settings ApplicationSettings) error {
	return c.send("core/applications/", http.MethodPost, settings)
}

// UpdateApplication patches an application.
func (c *AuthentikClient) UpdateApplication(slug string, settings ApplicationSettings) error {
	return c.send("core/applications/"+url.PathEscape(slug)+"/", http.MethodPatch, settings)
}

// DeleteApplication deletes an application.
func (c *AuthentikClient) DeleteApplication(slug string) error {
	return c.send("core/applications/"+url.PathEscape(slug)+"/", http.MethodDelete, nil)
}

// Outposts lists outposts.
func (c *AuthentikClient) Outposts() ([]OutpostRecord, error) {
	return listTyped[OutpostRecord](c, "outposts/instances/", "outpost")
}

// UpdateOutpost patches an outpost.
func (c *AuthentikClient) UpdateOutpost(pk PK, update OutpostUpdate) error {
	return c.send("outposts/instances/"+pk.String()+"/", http.MethodPatch, update)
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

// CreateServiceAccount creates a service account and returns its user key.
func (c *AuthentikClient) CreateServiceAccount(name string) (int64, error) {
	raw, err := c.call("core/users/service_account/", http.MethodPost, struct {
		Name        string `json:"name"`
		CreateGroup bool   `json:"create_group"`
		Expiring    bool   `json:"expiring"`
	}{Name: name})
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

// AddRoleUser grants a role to a user.
func (c *AuthentikClient) AddRoleUser(role PK, user int64) error {
	return c.send("rbac/roles/"+role.String()+"/add_user/", http.MethodPost, struct {
		PK int64 `json:"pk"`
	}{user})
}

// OutpostTokenKey reads the key of the embedded outpost token.
func (c *AuthentikClient) OutpostTokenKey(outpost PK) (secret.APIToken, error) {
	raw, err := c.call("core/tokens/"+"ak-outpost-"+outpost.String()+"-api"+"/view_key/", http.MethodGet, nil)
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

// CreateToken creates an API token.
func (c *AuthentikClient) CreateToken(settings TokenSettings) error {
	return c.send("core/tokens/", http.MethodPost, settings)
}

// sendSecret sends {"field": value}, the only bodies that carry a credential.
func (c *AuthentikClient) sendSecret(path, field string, value secret.Secret) error {
	body := secret.NewBuilder()
	defer body.Wipe()
	body.Literal(`{"` + field + `":`)
	if err := body.JSONString(value); err != nil {
		return syncErr("Unable to encode the %s", field)
	}
	body.Literal("}")
	payload := body.Payload()
	defer payload.Destroy()
	return c.send(path, http.MethodPost, payload)
}

// SetTokenKey sets the secret value of a token.
func (c *AuthentikClient) SetTokenKey(identifier string, key secret.APIToken) error {
	return c.sendSecret("core/tokens/"+url.PathEscape(identifier)+"/set_key/", "key", key.Secret())
}

// CreateUser creates an account.
func (c *AuthentikClient) CreateUser(user NewUser) (UserRecord, error) {
	raw, err := c.call("core/users/", http.MethodPost, user)
	if err != nil {
		return UserRecord{}, err
	}
	created, err := decodeUser(raw)
	if err != nil {
		return UserRecord{}, syncErr("Authentik did not return the created user %s", user.Username)
	}
	return created, nil
}

// UpdateUser patches an account.
func (c *AuthentikClient) UpdateUser(user int64, patch UserPatch) error {
	return c.send("core/users/"+strconv.FormatInt(user, 10)+"/", http.MethodPatch, patch)
}

// SetPassword sets an account password.
func (c *AuthentikClient) SetPassword(user int64, password secret.Secret) error {
	return c.sendSecret("core/users/"+strconv.FormatInt(user, 10)+"/set_password/", "password", password)
}

// DeleteUser deletes an account.
func (c *AuthentikClient) DeleteUser(user int64) error {
	return c.send("core/users/"+strconv.FormatInt(user, 10)+"/", http.MethodDelete, nil)
}
