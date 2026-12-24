package identity

import (
	"strconv"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/identityplan"
	"github.com/TheDirepack/Nix-nas/go/internal/identityrule"
	"github.com/TheDirepack/Nix-nas/go/internal/secret"
)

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
