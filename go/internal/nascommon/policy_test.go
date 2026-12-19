package nascommon

import (
	"errors"
	"strings"
	"testing"
)

func TestBaseIdentityRolesAreDistinctFromApplicationCapabilities(t *testing.T) {
	want := map[string]string{AdminGroup: "nas_admin", UserGroup: "nas_users", GuestGroup: "nas_guests", DisabledGroup: "nas_disabled"}
	for got, expected := range want {
		if got != expected || strings.HasPrefix(got, "application.") {
			t.Errorf("role %q want %q", got, expected)
		}
	}
	if len(ReservedGroups()) != 4 {
		t.Fatal("reserved groups")
	}
}

func TestApplicationCapabilityGroupIsCanonicalAndValidated(t *testing.T) {
	for _, tc := range [][3]string{
		{"copyparty", "files", "application.copyparty.files"},
		{"metrics-runtime", DefaultCapability, "application.metrics-runtime.access"},
	} {
		got, err := ApplicationCapabilityGroup(tc[0], tc[1])
		if err != nil || got != tc[2] {
			t.Errorf("%v: %q %v", tc, got, err)
		}
	}
	for _, id := range []string{"", "UPPER", "../demo", "demo_service", "demo\n"} {
		_, err := ApplicationCapabilityGroup(id, "access")
		var ve *ValueError
		if !errors.As(err, &ve) {
			t.Errorf("service %q accepted", id)
		}
	}
	for _, capability := range []string{"", "UPPER", "../admin", "capability_with_underscore"} {
		if _, err := ApplicationCapabilityGroup("demo", capability); err == nil {
			t.Errorf("capability %q accepted", capability)
		}
	}
	if _, err := ApplicationCapabilityGroup("Bad", "access"); err == nil || err.Error() != "Invalid V2 service id 'Bad'" {
		t.Errorf("message: %v", err)
	}
}

func TestApplicationCapabilityPolicyFailsClosedAndAdminBypasses(t *testing.T) {
	capability, _ := ApplicationCapabilityGroup("copyparty", "files")
	cases := []struct {
		name   string
		groups GroupSet
		bypass bool
		want   bool
	}{
		{"capability holder", NewGroupSet(capability), true, true},
		{"plain user", NewGroupSet(UserGroup), true, false},
		{"admin", NewGroupSet(AdminGroup), true, true},
		{"disabled admin", NewGroupSet(AdminGroup, DisabledGroup), true, false},
		{"admin without bypass", NewGroupSet(AdminGroup), false, false},
	}
	for _, tc := range cases {
		got, err := ApplicationCapabilityAllowed(tc.groups, "copyparty", "files", tc.bypass)
		if err != nil || got != tc.want {
			t.Errorf("%s: %v %v", tc.name, got, err)
		}
	}
	if _, err := ApplicationCapabilityAllowed(NewGroupSet(UserGroup), "BAD", "files", true); err == nil {
		t.Error("invalid id accepted for non-admin")
	}
}

func TestAccountRoleHelpersFailClosedForDisabledAccounts(t *testing.T) {
	if !AccountEnabled(NewGroupSet(UserGroup)) || AccountEnabled(NewGroupSet(UserGroup, DisabledGroup)) {
		t.Fatal("account_enabled")
	}
}

func TestParseSystemdShowUsesIDAsRecordKey(t *testing.T) {
	parsed := ParseSystemdShow("Id=demo.service\nActiveState=active\n\nId=second.service\nActiveState=inactive\nResult=success\n")
	if parsed["demo.service"]["ActiveState"] != "active" || parsed["second.service"]["Result"] != "success" {
		t.Fatalf("%v", parsed)
	}
	if len(ParseSystemdShow("")) != 0 || len(ParseSystemdShow("ActiveState=x\n")) != 0 {
		t.Fatal("records without Id kept")
	}
	crlf := ParseSystemdShow("Id=a.service\r\nX=1\r\n\r\nId=b.service\r\nX=2\r\n")
	if crlf["a.service"]["X"] != "1" || crlf["b.service"]["X"] != "2" {
		t.Fatalf("%v", crlf)
	}
	if ParseSystemdShow("Id=a.service\nExecStart=a=b\n")["a.service"]["ExecStart"] != "a=b" {
		t.Fatal("value with equals")
	}
}

func TestApplicationCapabilityGroupAcceptsLongestValidIdentifiers(t *testing.T) {
	service := "a" + strings.Repeat("1", 63)
	capability := "a" + strings.Repeat("1", 63)
	got, err := ApplicationCapabilityGroup(service, capability)
	if err != nil || got != "application."+service+"."+capability {
		t.Fatalf("%q %v", got, err)
	}
	if _, err := ApplicationCapabilityGroup(service+"1", "access"); err == nil {
		t.Fatal("65-character service id accepted")
	}
	for _, capability := range []string{"a" + strings.Repeat("1", 64), "view.all", "Access", "-access", ""} {
		if _, err := ApplicationCapabilityGroup("demo", capability); err == nil {
			t.Fatalf("%q accepted", capability)
		}
	}
}
