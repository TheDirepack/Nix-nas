package identity

import (
	"slices"
	"strings"
	"testing"
)

func TestAgentChangesOnlyOrdinaryAccounts(t *testing.T) {
	setup := func(t *testing.T) *fakeAK {
		f := accountAK(t)
		f.groups = append(f.groups,
			GroupRecord{PK: spk("console"), Name: group("application.cockpit.admin")},
			GroupRecord{PK: spk("odd"), Rejected: "a|b", Superuser: true},
			GroupRecord{PK: spk("super"), Name: group("application.demo.root"), Superuser: true})
		addUser(f, 1, "boss", true, "nas_admin")
		addUser(f, 2, "alice", true, "nas_users")
		addUser(f, 3, "hidden", true, "nas_users")
		f.users[len(f.users)-1].GroupPKs = append(f.users[len(f.users)-1].GroupPKs, spk("odd"))
		return f
	}
	for name, test := range map[string]struct {
		change AgentChange
		refuse string
		call   string
	}{
		"grant":              {AgentChange{Action: "grant", User: "alice", Application: "demo", Capability: "access"}, "", "SetCapability application.demo.access 2 true"},
		"grant Cockpit":      {AgentChange{Action: "grant", User: "alice", Application: "cockpit", Capability: "admin"}, "may not give", ""},
		"grant a role":       {AgentChange{Action: "grant", User: "alice", Application: "nas_admin", Capability: "access"}, "may not give", ""},
		"grant superuser":    {AgentChange{Action: "grant", User: "alice", Application: "demo", Capability: "root"}, "outside what", ""},
		"grant unknown":      {AgentChange{Action: "grant", User: "alice", Application: "demo", Capability: "other"}, "no access called", ""},
		"revoke of nothing":  {AgentChange{Action: "revoke", User: "alice", Application: "demo", Capability: "access"}, "", ""},
		"administrator":      {AgentChange{Action: "disable", User: "boss"}, "may not change boss", ""},
		"other superuser":    {AgentChange{Action: "disable", User: "hidden"}, "may not change hidden", ""},
		"reserved":           {AgentChange{Action: "create", User: "akadmin"}, "may not change akadmin", ""},
		"disable":            {AgentChange{Action: "disable", User: "alice"}, "", "UpdateUser"},
		"create":             {AgentChange{Action: "create", User: "carol", Email: "carol@example.net"}, "", "CreateUser"},
		"create existing":    {AgentChange{Action: "create", User: "alice"}, "exists already", ""},
		"disable nobody":     {AgentChange{Action: "disable", User: "nobody"}, "does not exist", ""},
		"make administrator": {AgentChange{Action: "promote", User: "alice"}, "Unsupported", ""},
	} {
		t.Run(name, func(t *testing.T) {
			f := setup(t)
			_, err := ApplyAgentChange(f, test.change)
			if (err != nil) != (test.refuse != "") || err != nil && !strings.Contains(err.Error(), test.refuse) {
				t.Fatalf("error = %v, want %q", err, test.refuse)
			}
			writes := slices.DeleteFunc(slices.Clone(f.calls), func(call string) bool {
				return !strings.HasPrefix(call, "SetCapability") && !strings.HasPrefix(call, "UpdateUser") && !strings.HasPrefix(call, "CreateUser")
			})
			if test.call == "" && len(writes) != 0 || test.call != "" && (len(writes) == 0 || !strings.HasPrefix(writes[0], test.call)) {
				t.Fatalf("writes = %v, want %q", writes, test.call)
			}
		})
	}
}
