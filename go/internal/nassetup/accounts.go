package nassetup

import (
	"encoding/json"

	"github.com/TheDirepack/Nix-nas/go/internal/firststartrule"
	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
	"github.com/TheDirepack/Nix-nas/go/internal/secret"
	"github.com/TheDirepack/Nix-nas/go/internal/setupconfig"
)

func role(name string) Group {
	group, err := NewGroup(name)
	if err != nil {
		return Group{}
	}
	return group
}

// The identity roles come from the NAS policy environment.
var (
	roleAdmin    = role(nascommon.AdminGroup)
	roleUser     = role(nascommon.UserGroup)
	roleGuest    = role(nascommon.GuestGroup)
	roleDisabled = role(nascommon.DisabledGroup)
)

func hasGroup(groups []Group, want Group) bool {
	for _, group := range groups {
		if group == want {
			return true
		}
	}
	return false
}

// planAccount is one account of an identity plan. Password is a secret and
// never serializes; it reaches nas-identity-sync only through its stdin.
type planAccount struct {
	Username   Username
	Name       string
	Email      string
	Active     bool
	Groups     []Group
	Attributes map[string]json.RawMessage
	Password   *secret.Secret
}

type accountPlan struct {
	Accounts []*planAccount
}

// accountFields is the non-secret wire form of a planAccount.
type accountFields struct {
	Username   Username                   `json:"username"`
	Name       string                     `json:"name"`
	Email      string                     `json:"email"`
	Active     bool                       `json:"active"`
	Groups     []Group                    `json:"groups"`
	Attributes map[string]json.RawMessage `json:"attributes"`
}

func (a *planAccount) fields() accountFields {
	groups, attributes := a.Groups, a.Attributes
	if groups == nil {
		groups = []Group{}
	}
	if attributes == nil {
		attributes = map[string]json.RawMessage{}
	}
	return accountFields{a.Username, a.Name, a.Email, a.Active, groups, attributes}
}

func planFromConfig(account setupconfig.Account) (*planAccount, error) {
	username, err := NewUsername(account.Username)
	if err != nil {
		return nil, setupErrorf("Account username is unsafe: %v", err)
	}
	if !firststartrule.AccountOK(account.Username) {
		return nil, setupErrorf("Account username %s is reserved for Authentik or the appliance", username)
	}
	item := &planAccount{Username: username, Name: account.Name, Email: account.Email, Active: account.Active,
		Attributes: map[string]json.RawMessage{}}
	for _, name := range account.Groups {
		group, err := NewGroup(name)
		if err != nil {
			return nil, setupErrorf("Account %s has an invalid group: %v", username, err)
		}
		item.Groups = append(item.Groups, group)
	}
	for key, value := range account.Attributes {
		encoded, err := json.Marshal(value)
		if err != nil {
			return nil, err
		}
		item.Attributes[key] = encoded
	}
	return item, nil
}

// destroyPasswords wipes every secret of the plan.
func (p *accountPlan) destroyPasswords() {
	for _, account := range p.Accounts {
		if account.Password != nil {
			account.Password.Destroy()
			account.Password = nil
		}
	}
}

// identityPlan reads only the declared password files.
func identityPlan(config *setupconfig.Config) (*accountPlan, error) {
	plan := &accountPlan{}
	for _, account := range config.Accounts {
		item, err := planFromConfig(account)
		if err != nil {
			plan.destroyPasswords()
			return nil, err
		}
		if account.PasswordFile != nil && *account.PasswordFile != "" {
			password, err := setupconfig.ReadPasswordFile(*account.PasswordFile, account.Username)
			if err != nil {
				plan.destroyPasswords()
				return nil, err
			}
			item.Password = &password
		}
		plan.Accounts = append(plan.Accounts, item)
	}
	return plan, nil
}

// accountPayload renders the apply-accounts stdin document.
func accountPayload(plan *accountPlan) (secret.Payload, error) {
	builder := secret.NewBuilder()
	builder.Literal(`{"schemaVersion":1,"accounts":[`)
	for index, account := range plan.Accounts {
		if index > 0 {
			builder.Literal(",")
		}
		encoded, err := json.Marshal(account.fields())
		if err != nil {
			builder.Wipe()
			return secret.Payload{}, err
		}
		if account.Password == nil {
			builder.Literal(string(encoded))
			continue
		}
		builder.Literal(string(encoded[:len(encoded)-1]) + `,"password":`)
		if err := builder.JSONString(*account.Password); err != nil {
			builder.Wipe()
			return secret.Payload{}, setupErrorf("The password of %s is not usable: %v", account.Username, err)
		}
		builder.Literal("}")
	}
	builder.Literal("]}\n")
	return builder.Payload(), nil
}

// applyAccounts hands the plan to nas-identity-sync and returns its result object.
func (s *Setup) applyAccounts(payload secret.Payload) (json.RawMessage, error) {
	command, err := s.coordinatedChild([]string{"nas-identity-sync", "apply-accounts", "-"})
	if err != nil {
		payload.Destroy()
		return nil, err
	}
	result, err := s.runRoot(command, RunOpts{Input: &payload, OwnErrors: true})
	if err != nil {
		return nil, err
	}
	value, err := jsonObject(result.Stdout)
	if err != nil {
		return nil, setupErrorf("nas-identity-sync returned an invalid account result")
	}
	return value, nil
}

func (s *Setup) applyPlan(plan *accountPlan) (json.RawMessage, error) {
	payload, err := accountPayload(plan)
	if err != nil {
		return nil, err
	}
	return s.applyAccounts(payload)
}
