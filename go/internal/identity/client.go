package identity

import (
	"encoding/json"
	"net/url"
	"strconv"
	"strings"
)

// AuthentikClient is the HTTP implementation of Authentik.
type AuthentikClient struct {
	base  BaseURL
	token Token
	http  *httpDoer
}

// NewAuthentikClient builds a client for base authenticated with token.
func NewAuthentikClient(base BaseURL, token Token) *AuthentikClient {
	return &AuthentikClient{base: base, token: token, http: newHTTPDoer()}
}

func (c *AuthentikClient) apiURL(path string) string {
	return c.base.String() + "/api/v3/" + path
}

func (c *AuthentikClient) call(path, method string, body any) (json.RawMessage, error) {
	return c.http.JSON(c.apiURL(path), method, body, map[string]string{"Authorization": "Bearer " + c.token.Reveal()})
}

type listPage struct {
	Results    []json.RawMessage `json:"results"`
	Pagination struct {
		Next int `json:"next"`
	} `json:"pagination"`
}

// list follows pagination, rejecting loops and malformed shapes.
func (c *AuthentikClient) list(path string) ([]json.RawMessage, error) {
	separator := "?"
	if strings.Contains(path, "?") {
		separator = "&"
	}
	next := c.apiURL(path + separator + "page_size=100")
	var output []json.RawMessage
	seen := map[string]struct{}{}
	for pages := 0; next != ""; pages++ {
		if _, loop := seen[next]; loop || pages > 10000 {
			return nil, syncErr("Authentik returned a pagination loop for %s", path)
		}
		seen[next] = struct{}{}
		raw, err := c.http.JSON(next, "GET", nil, map[string]string{"Authorization": "Bearer " + c.token.Reveal()})
		if err != nil {
			return nil, err
		}
		var page listPage
		if err := decodeLenient(raw, &page); err != nil || page.Results == nil {
			return nil, syncErr("Authentik endpoint %s did not return a result list", path)
		}
		output = append(output, page.Results...)
		if page.Pagination.Next <= 0 {
			break
		}
		parsed, err := url.Parse(next)
		if err != nil {
			return nil, syncErrFrom(err, "Authentik returned an invalid pagination URL for %s", path)
		}
		query := parsed.Query()
		query.Set("page", strconv.Itoa(page.Pagination.Next))
		parsed.RawQuery = query.Encode()
		next = parsed.String()
	}
	return output, nil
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
	return c.send("core/groups/", "POST", struct {
		Name        GroupName `json:"name"`
		IsSuperuser bool      `json:"is_superuser"`
		Attributes  struct{}  `json:"attributes"`
	}{Name: name, IsSuperuser: superuser})
}

// SetGroupSuperuser changes the superuser flag of a group.
func (c *AuthentikClient) SetGroupSuperuser(group PK, superuser bool) error {
	return c.send("core/groups/"+quoteAll(group.String())+"/", "PATCH", struct {
		IsSuperuser bool `json:"is_superuser"`
	}{superuser})
}

// AddGroupUser adds a user to a group.
func (c *AuthentikClient) AddGroupUser(group PK, user int64) error {
	return c.send("core/groups/"+quoteAll(group.String())+"/add_user/", "POST", struct {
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
	raw, err := c.call("providers/proxy/", "POST", settings)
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
	return c.send("providers/proxy/"+quoteAll(pk.String())+"/", "PATCH", settings)
}

// DeleteProxyProvider deletes a provider.
func (c *AuthentikClient) DeleteProxyProvider(pk PK) error {
	return c.send("providers/proxy/"+quoteAll(pk.String())+"/", "DELETE", nil)
}

// Applications lists applications.
func (c *AuthentikClient) Applications() ([]ApplicationRecord, error) {
	return listTyped[ApplicationRecord](c, "core/applications/", "application")
}

// ApplicationPresent asks, as a superuser, whether the slug exists regardless
// of policy bindings.
func (c *AuthentikClient) ApplicationPresent(slug string) (bool, error) {
	apps, err := listTyped[ApplicationRecord](c, "core/applications/?superuser_full_list=true&slug="+quoteAll(slug), "application")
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
	return c.send("core/applications/", "POST", settings)
}

// UpdateApplication patches an application.
func (c *AuthentikClient) UpdateApplication(slug string, settings ApplicationSettings) error {
	return c.send("core/applications/"+quoteAll(slug)+"/", "PATCH", settings)
}

// DeleteApplication deletes an application.
func (c *AuthentikClient) DeleteApplication(slug string) error {
	return c.send("core/applications/"+quoteAll(slug)+"/", "DELETE", nil)
}

// Outposts lists outposts.
func (c *AuthentikClient) Outposts() ([]OutpostRecord, error) {
	return listTyped[OutpostRecord](c, "outposts/instances/", "outpost")
}

// UpdateOutpost patches an outpost.
func (c *AuthentikClient) UpdateOutpost(pk PK, update OutpostUpdate) error {
	return c.send("outposts/instances/"+quoteAll(pk.String())+"/", "PATCH", update)
}

// FindUser looks one user up by exact username.
func (c *AuthentikClient) FindUser(username string) (*UserRecord, error) {
	raw, err := c.list("core/users/?username=" + quoteAll(username))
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
	raw, err := c.call("core/users/service_account/", "POST", struct {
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
	roles, err := listTyped[RoleRecord](c, "rbac/roles/?name="+quoteAll(name), "role")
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
func (c *AuthentikClient) AddRoleUser(role string, user int64) error {
	return c.send("rbac/roles/"+quoteAll(role)+"/add_user/", "POST", struct {
		PK int64 `json:"pk"`
	}{user})
}

// OutpostTokenKey reads the key of the embedded outpost token.
func (c *AuthentikClient) OutpostTokenKey(outpost string) (Token, error) {
	raw, err := c.call("core/tokens/"+quoteAll("ak-outpost-"+outpost+"-api")+"/view_key/", "GET", nil)
	if err != nil {
		return Token{}, err
	}
	var key struct {
		Key string `json:"key"`
	}
	if err := decodeLenient(raw, &key); err != nil {
		return Token{}, syncErr("Authentik embedded outpost token key is unavailable")
	}
	token, err := NewToken(key.Key)
	if err != nil {
		return Token{}, syncErr("Authentik embedded outpost token key is unavailable")
	}
	return token, nil
}

// TokenExists reports whether a token identifier exists.
func (c *AuthentikClient) TokenExists(identifier string) (bool, error) {
	tokens, err := listTyped[struct {
		Identifier string `json:"identifier"`
	}](c, "core/tokens/?identifier="+quoteAll(identifier), "token")
	if err != nil {
		return false, err
	}
	for _, token := range tokens {
		if token.Identifier == identifier {
			return true, nil
		}
	}
	return false, nil
}

// CreateToken creates an API token.
func (c *AuthentikClient) CreateToken(settings TokenSettings) error {
	return c.send("core/tokens/", "POST", settings)
}

// SetTokenKey sets the secret value of a token.
func (c *AuthentikClient) SetTokenKey(identifier string, key Token) error {
	return c.send("core/tokens/"+quoteAll(identifier)+"/set_key/", "POST", struct {
		Key string `json:"key"`
	}{key.Reveal()})
}

// CreateUser creates an account.
func (c *AuthentikClient) CreateUser(user NewUser) (UserRecord, error) {
	raw, err := c.call("core/users/", "POST", user)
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
	return c.send("core/users/"+strconv.FormatInt(user, 10)+"/", "PATCH", patch)
}

type passwordBody struct{ password Password }

func (b passwordBody) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		Password string `json:"password"`
	}{b.password.Reveal()})
}

// SetPassword sets an account password.
func (c *AuthentikClient) SetPassword(user int64, password Password) error {
	return c.send("core/users/"+strconv.FormatInt(user, 10)+"/set_password/", "POST", passwordBody{password})
}

// DeleteUser deletes an account.
func (c *AuthentikClient) DeleteUser(user int64) error {
	return c.send("core/users/"+strconv.FormatInt(user, 10)+"/", "DELETE", nil)
}
