package identity

import (
	"io"
	"slices"
	"strconv"

	"github.com/TheDirepack/Nix-nas/go/internal/agentrule"
	"github.com/TheDirepack/Nix-nas/go/internal/identityplan"
	"github.com/TheDirepack/Nix-nas/go/internal/identityrule"
)

// AgentChange is one change of an account that an agent asked for. It never
// touches an administrator or a role above that of a user.
type AgentChange struct {
	// Action is create, disable, grant or revoke.
	Action string `json:"action"`
	User   string `json:"user"`
	// Name and Email belong to create.
	Name  string `json:"name,omitempty"`
	Email string `json:"email,omitempty"`
	// Application and Capability belong to grant and revoke.
	Application string `json:"application,omitempty"`
	Capability  string `json:"capability,omitempty"`
}

const maxAgentChange = 16 << 10

// ReadAgentChange reads one change from stdin.
func ReadAgentChange(stdin io.Reader) (AgentChange, error) {
	raw, err := io.ReadAll(io.LimitReader(stdin, maxAgentChange+1))
	if err != nil {
		return AgentChange{}, err
	}
	if len(raw) > maxAgentChange {
		return AgentChange{}, syncErr("the change of the account is too large")
	}
	var change AgentChange
	if err := decodeStrict(raw, &change); err != nil {
		return AgentChange{}, syncErrFrom(err, "Invalid change of an account: %s", err)
	}
	return change, nil
}

// ApplyAgentChange makes one change after a new look at the account.
func ApplyAgentChange(a Authentik, change AgentChange) (map[string]any, error) {
	username, err := NewUsername(change.User)
	if err != nil {
		return nil, err
	}
	groups, err := a.Groups()
	if err != nil {
		return nil, err
	}
	users, err := a.Users()
	if err != nil {
		return nil, err
	}
	held, err := memberships(users, groups)
	if err != nil {
		return nil, err
	}
	at := slices.IndexFunc(users, func(user UserRecord) bool { return user.Username == username.String() })
	if change.Action == "create" {
		if at >= 0 {
			return nil, syncErr("The account %s exists already", username)
		}
	} else if at < 0 {
		return nil, syncErr("The account %s does not exist", username)
	}
	administrator := at >= 0 && administers(users[at], held[users[at].PK.String()], groups)
	if !agentrule.MayManage(true, identityrule.Reserved(username.String()), administrator) {
		return nil, syncErr("An agent may not change %s", username)
	}
	account := Account{Username: username, Active: true, Roles: roleSet(identityrule.Roles{User: true})}
	switch change.Action {
	case "create":
		account.Name, account.Email = orText(change.Name, username.String()), change.Email
	case "disable":
		if !users[at].Active {
			return done(change, false), nil
		}
		account.Name, account.Active, account.Roles = orText(users[at].Name, username.String()), false, roleSet(identityrule.Roles{Disabled: true})
	case "grant", "revoke":
		return setCapability(a, change, users[at], held[users[at].PK.String()], groups)
	default:
		return nil, syncErr("Unsupported change of an account")
	}
	if _, err := writeAccount(a, account); err != nil {
		return nil, err
	}
	return done(change, true), nil
}

func done(change AgentChange, changed bool) map[string]any {
	return map[string]any{"ok": true, "action": change.Action, "user": change.User, "changed": changed}
}

// administers reports whether an account has the administrator role or belongs
// to any other group of superusers. A group counts also when its name is one
// that the appliance refuses.
func administers(user UserRecord, held GroupSet, groups []GroupRecord) bool {
	key := user.PK.String()
	return held.Has(RoleAdmin()) || slices.ContainsFunc(groups, func(group GroupRecord) bool {
		return group.Superuser &&
			(slices.ContainsFunc(user.GroupPKs, func(pk PK) bool { return pk.String() == group.PK.String() }) ||
				slices.ContainsFunc(group.Members, func(member MemberRecord) bool { return member.PK.String() == key }))
	})
}

func setCapability(a Authentik, change AgentChange, user UserRecord, held GroupSet, groups []GroupRecord) (map[string]any, error) {
	name, ok := agentrule.MayAssign(change.Application, change.Capability)
	if !ok {
		return nil, syncErr("An agent may not give this access")
	}
	at := slices.IndexFunc(groups, func(group GroupRecord) bool { return group.Name.String() == name })
	if at < 0 {
		return nil, syncErr("The application %s has no access called %s", change.Application, change.Capability)
	}
	group, grant := groups[at], change.Action == "grant"
	if held.Has(group.Name) == grant {
		return done(change, false), nil
	}
	pk, err := user.DetailPK()
	if err != nil {
		return nil, err
	}
	approval, refusal := newRead().ApproveCapability(grant, change.Application, change.Capability, group.PK.String(), group.Superuser,
		user.Username, strconv.FormatInt(pk, 10), administers(user, held, groups))
	if refusal != identityplan.Approved {
		return nil, refused(refusal, user.Username)
	}
	return done(change, true), a.SetCapability(approval, grant)
}
