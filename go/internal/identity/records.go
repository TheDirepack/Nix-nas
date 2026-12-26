package identity

import (
	"encoding/json"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/identityplan"
	"github.com/TheDirepack/Nix-nas/go/internal/secret"
)

// MemberRecord is one group member: always a key, with a username when the
// API expanded users.
type MemberRecord struct {
	PK       PK
	Username string
}

// GroupRecord is an Authentik group. Name is empty when the group has a name
// that GroupName refuses; Rejected holds it then and the group grants nothing.
type GroupRecord struct {
	PK        PK
	Name      GroupName
	Rejected  string
	Superuser bool
	Members   []MemberRecord
}

// UserRecord is an Authentik user.
type UserRecord struct {
	PK         PK
	NumPK      *int64
	Username   string
	Type       string
	Name       string
	Email      string
	Active     bool
	GroupPKs   []PK
	GroupNames []GroupName
	Attributes Attributes
}

// DetailPK returns the numeric key used by user detail routes.
func (u UserRecord) DetailPK() (int64, error) {
	if u.NumPK != nil {
		return *u.NumPK, nil
	}
	if n, ok := u.PK.Int(); ok {
		return n, nil
	}
	return 0, syncErr("Authentik user %q has no numeric primary key", u.Username)
}

type wireMember struct {
	PK       PK      `json:"pk"`
	Username *string `json:"username"`
}

type wireGroup struct {
	PK          PK           `json:"pk"`
	Name        string       `json:"name"`
	IsSuperuser *bool        `json:"is_superuser"`
	Users       []PK         `json:"users"`
	UsersObj    []wireMember `json:"users_obj"`
}

type wireGroupRef struct {
	PK   *PK     `json:"pk"`
	Name *string `json:"name"`
}

type wireUser struct {
	PK         PK             `json:"pk"`
	NumPK      *int64         `json:"num_pk"`
	Username   string         `json:"username"`
	Type       string         `json:"type"`
	Name       string         `json:"name"`
	Email      string         `json:"email"`
	IsActive   *bool          `json:"is_active"`
	Groups     []PK           `json:"groups"`
	GroupsObj  []wireGroupRef `json:"groups_obj"`
	Attributes Attributes     `json:"attributes"`
}

func decodeGroup(raw json.RawMessage) (GroupRecord, error) {
	var wire wireGroup
	if err := decodeLenient(raw, &wire); err != nil {
		return GroupRecord{}, syncErrFrom(err, "Authentik returned an invalid group: %s", err)
	}
	if wire.PK.IsZero() || wire.Name == "" {
		return GroupRecord{}, syncErr("Authentik returned a group without a primary key or name")
	}
	record := GroupRecord{PK: wire.PK, Superuser: wire.IsSuperuser != nil && *wire.IsSuperuser}
	var err error
	if record.Name, err = NewGroupName(wire.Name); err != nil {
		record.Rejected = wire.Name
	}
	if wire.UsersObj != nil {
		for _, member := range wire.UsersObj {
			name := ""
			if member.Username != nil {
				name = *member.Username
			}
			record.Members = append(record.Members, MemberRecord{PK: member.PK, Username: name})
		}
	} else {
		for _, pk := range wire.Users {
			record.Members = append(record.Members, MemberRecord{PK: pk})
		}
	}
	return record, nil
}

func decodeUser(raw json.RawMessage) (UserRecord, error) {
	var wire wireUser
	if err := decodeLenient(raw, &wire); err != nil {
		return UserRecord{}, syncErrFrom(err, "Authentik returned an invalid user: %s", err)
	}
	if wire.PK.IsZero() || wire.Username == "" || wire.IsActive == nil {
		return UserRecord{}, syncErr("Authentik returned a user without a primary key, username or is_active flag")
	}
	record := UserRecord{
		PK: wire.PK, NumPK: wire.NumPK, Username: wire.Username, Type: wire.Type, Name: wire.Name, Email: wire.Email,
		Active: *wire.IsActive, GroupPKs: wire.Groups, Attributes: wire.Attributes,
	}
	for _, ref := range wire.GroupsObj {
		if ref.Name != nil {
			if name, err := NewGroupName(*ref.Name); err == nil {
				record.GroupNames = append(record.GroupNames, name)
			}
		} else if ref.PK != nil {
			record.GroupPKs = append(record.GroupPKs, *ref.PK)
		}
	}
	return record, nil
}

// FlowRecord is an Authentik flow.
type FlowRecord struct {
	PK   PK     `json:"pk"`
	Slug string `json:"slug"`
}

// ScopeMappingRecord is an Authentik scope property mapping.
type ScopeMappingRecord struct {
	PK        PK     `json:"pk"`
	ScopeName string `json:"scope_name"`
}

// ProviderSettings are the proxy provider fields this appliance owns.
type ProviderSettings struct {
	Name                      string `json:"name"`
	Mode                      string `json:"mode"`
	ExternalHost              string `json:"external_host"`
	InternalHost              string `json:"internal_host"`
	InternalHostSSLValidation bool   `json:"internal_host_ssl_validation"`
	PropertyMappings          []PK   `json:"property_mappings"`
	AuthenticationFlow        PK     `json:"authentication_flow"`
	AuthorizationFlow         PK     `json:"authorization_flow"`
	InvalidationFlow          PK     `json:"invalidation_flow"`
}

// ProviderRecord is an existing proxy provider. Settings are decoded on
// demand because unrelated providers need not carry every field.
type ProviderRecord struct {
	PK   PK
	Name string
	raw  json.RawMessage
}

type wireProvider struct {
	PK                        PK      `json:"pk"`
	Name                      *string `json:"name"`
	Mode                      *string `json:"mode"`
	ExternalHost              *string `json:"external_host"`
	InternalHost              *string `json:"internal_host"`
	InternalHostSSLValidation *bool   `json:"internal_host_ssl_validation"`
	PropertyMappings          *[]PK   `json:"property_mappings"`
	AuthenticationFlow        *PK     `json:"authentication_flow"`
	AuthorizationFlow         *PK     `json:"authorization_flow"`
	InvalidationFlow          *PK     `json:"invalidation_flow"`
}

func decodeProvider(raw json.RawMessage) (ProviderRecord, error) {
	var wire struct {
		PK   PK     `json:"pk"`
		Name string `json:"name"`
	}
	if err := decodeLenient(raw, &wire); err != nil {
		return ProviderRecord{}, syncErrFrom(err, "Authentik returned an invalid proxy provider: %s", err)
	}
	return ProviderRecord{PK: wire.PK, Name: wire.Name, raw: raw}, nil
}

// Settings returns the snapshot used to roll the provider back, requiring
// every owned field to be present.
func (p ProviderRecord) Settings() (ProviderSettings, error) {
	var wire wireProvider
	if err := decodeLenient(p.raw, &wire); err != nil {
		return ProviderSettings{}, syncErrFrom(err, "Authentik %s provider is invalid: %s", p.Name, err)
	}
	var missing []string
	need := func(present bool, name string) {
		if !present {
			missing = append(missing, name)
		}
	}
	need(wire.Name != nil, "name")
	need(wire.Mode != nil, "mode")
	need(wire.ExternalHost != nil, "external_host")
	need(wire.InternalHost != nil, "internal_host")
	need(wire.InternalHostSSLValidation != nil, "internal_host_ssl_validation")
	need(wire.PropertyMappings != nil, "property_mappings")
	need(wire.AuthenticationFlow != nil, "authentication_flow")
	need(wire.AuthorizationFlow != nil, "authorization_flow")
	need(wire.InvalidationFlow != nil, "invalidation_flow")
	if len(missing) > 0 {
		return ProviderSettings{}, syncErr("Authentik %s provider cannot be transactionally updated; "+
			"rollback fields are missing: %s", p.Name, strings.Join(missing, ", "))
	}
	return ProviderSettings{
		Name: *wire.Name, Mode: *wire.Mode, ExternalHost: *wire.ExternalHost, InternalHost: *wire.InternalHost,
		InternalHostSSLValidation: *wire.InternalHostSSLValidation, PropertyMappings: *wire.PropertyMappings,
		AuthenticationFlow: *wire.AuthenticationFlow, AuthorizationFlow: *wire.AuthorizationFlow,
		InvalidationFlow: *wire.InvalidationFlow,
	}, nil
}

// ApplicationSettings are the application fields this appliance owns. The
// optional metadata fields are omitted when nil.
type ApplicationSettings struct {
	Name            string  `json:"name"`
	Slug            string  `json:"slug"`
	Provider        *PK     `json:"provider"`
	MetaLaunchURL   string  `json:"meta_launch_url"`
	MetaDescription *string `json:"meta_description,omitempty"`
	MetaPublisher   *string `json:"meta_publisher,omitempty"`
	OpenInNewTab    *bool   `json:"open_in_new_tab,omitempty"`
}

// ApplicationRecord is an existing application.
type ApplicationRecord struct {
	Name            string `json:"name"`
	Slug            string `json:"slug"`
	Provider        *PK    `json:"provider"`
	MetaLaunchURL   string `json:"meta_launch_url"`
	MetaDescription string `json:"meta_description"`
	MetaPublisher   string `json:"meta_publisher"`
	OpenInNewTab    bool   `json:"open_in_new_tab"`
}

// OutpostConfig is the opaque configuration object of an outpost.
type OutpostConfig map[string]json.RawMessage

// OutpostRecord is an Authentik outpost.
type OutpostRecord struct {
	PK        PK            `json:"pk"`
	Managed   *string       `json:"managed"`
	Providers []PK          `json:"providers"`
	Config    OutpostConfig `json:"config"`
}

// IsEmbedded reports whether this is the embedded outpost.
func (o OutpostRecord) IsEmbedded() bool {
	return o.Managed != nil && *o.Managed == embeddedOutpostManaged
}

// OutpostUpdate is a provider list update, with the configuration when it changes.
type OutpostUpdate struct {
	Providers []PK           `json:"providers"`
	Config    *OutpostConfig `json:"config,omitempty"`
}

// RoleRecord is an Authentik RBAC role.
type RoleRecord struct {
	PK   PK     `json:"pk"`
	Name string `json:"name"`
}

// NewUser is the body creating an account.
type NewUser struct {
	Username   string     `json:"username"`
	Path       string     `json:"path"`
	Type       string     `json:"type"`
	Name       string     `json:"name"`
	Email      string     `json:"email"`
	IsActive   bool       `json:"is_active"`
	Groups     []PK       `json:"groups"`
	Attributes Attributes `json:"attributes"`
}

// UserPatch updates an account; nil fields are omitted.
type UserPatch struct {
	Name       *string     `json:"name,omitempty"`
	Email      *string     `json:"email,omitempty"`
	IsActive   *bool       `json:"is_active,omitempty"`
	Groups     *[]PK       `json:"groups,omitempty"`
	Attributes *Attributes `json:"attributes,omitempty"`
}

// TokenRecord is an existing Authentik token, without its key.
type TokenRecord struct {
	Identifier string `json:"identifier"`
	Intent     string `json:"intent"`
	User       PK     `json:"user"`
}

// TokenSettings creates an API token.
type TokenSettings struct {
	Identifier  string `json:"identifier"`
	Intent      string `json:"intent"`
	User        int64  `json:"user"`
	Description string `json:"description"`
	Expiring    bool   `json:"expiring"`
}

// Authentik is the typed subset of the Authentik API the reconcilers use.
// Implementations validate every response at the boundary. Every method that
// changes Authentik takes the approval that identityplan issued for exactly
// that request.
type Authentik interface {
	AdminEvents() ([]AdminEvent, error)
	Users() ([]UserRecord, error)
	Groups() ([]GroupRecord, error)
	CreateGroup(*identityplan.Approval) error
	SetGroupSuperuser(*identityplan.Approval) error
	AddGroupUser(*identityplan.Approval) error
	SetCapability(ap *identityplan.Approval, grant bool) error

	Flows() ([]FlowRecord, error)
	ScopeMappings() ([]ScopeMappingRecord, error)
	ProxyProviders() ([]ProviderRecord, error)
	CreateProxyProvider(*identityplan.Approval, ProviderSettings) (PK, error)
	UpdateProxyProvider(*identityplan.Approval, ProviderSettings) error
	DeleteProxyProvider(*identityplan.Approval) error
	Applications() ([]ApplicationRecord, error)
	ApplicationPresent(slug string) (bool, error)
	CreateApplication(*identityplan.Approval, ApplicationSettings) error
	UpdateApplication(*identityplan.Approval, ApplicationSettings) error
	DeleteApplication(*identityplan.Approval) error
	Outposts() ([]OutpostRecord, error)
	UpdateOutpost(*identityplan.Approval, OutpostUpdate) error

	FindUser(username string) (*UserRecord, error)
	CreateServiceAccount(*identityplan.Approval) (int64, error)
	FindRole(name string) (*RoleRecord, error)
	AddRoleUser(*identityplan.Approval) error
	OutpostTokenKey(outpost PK) (secret.APIToken, error)
	FindToken(identifier string) (*TokenRecord, error)
	CreateToken(ap *identityplan.Approval, description string) error
	SetTokenKey(*identityplan.Approval, secret.APIToken) error

	CreateUser(*identityplan.Approval, NewUser) (UserRecord, error)
	UpdateUser(*identityplan.Approval, UserPatch) error
	SetPassword(*identityplan.Approval, secret.Secret) error
	DeleteUser(*identityplan.Approval) error
}
