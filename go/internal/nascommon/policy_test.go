package nascommon

import (
	"bytes"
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

func TestSplitGroupsAcceptsDelimitersAndDeduplicates(t *testing.T) {
	got := SplitGroups("nas_users, application.demo.access, nas_users").Sorted()
	if strings.Join(got, "|") != "application.demo.access|nas_users" {
		t.Fatalf("got %v", got)
	}
	if len(SplitGroups(" , ,")) != 0 {
		t.Fatal("empty names kept")
	}
}

func TestSplitGroupsRejectsControlCharactersAndResourceExhaustion(t *testing.T) {
	var diagnostics bytes.Buffer
	original := Stderr
	Stderr = &diagnostics
	defer func() { Stderr = original }()
	var many []string
	for i := 0; i <= MaxGroups; i++ {
		many = append(many, "g"+strings.Repeat("x", i%3))
	}
	manyUnique := make([]string, 0, MaxGroups+1)
	for i := 0; i <= MaxGroups; i++ {
		manyUnique = append(manyUnique, "g"+strings.Repeat("a", i/26)+string(rune('a'+i%26)))
	}
	cases := map[string]string{
		"newline":          "nas_users\napplication.demo.access",
		"oversized":        strings.Repeat("x", MaxGroupHeaderBytes+1),
		"too many":         strings.Join(manyUnique, ","),
		"long name":        strings.Repeat("x", MaxGroupNameLength+1),
		"control in name":  "nas_users, bad\x0bname",
		"delete character": "\x7f",
	}
	for name, header := range cases {
		if got := SplitGroups(header); len(got) != 0 {
			t.Errorf("%s accepted: %v", name, got)
		}
	}
	if strings.Count(diagnostics.String(), "nas-identity-policy: rejected") != len(cases) {
		t.Fatalf("diagnostics: %q", diagnostics.String())
	}
	_ = many
	if got := SplitGroups(strings.Repeat("é", MaxGroupNameLength)); len(got) != 1 {
		t.Fatal("name length is counted in characters")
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
