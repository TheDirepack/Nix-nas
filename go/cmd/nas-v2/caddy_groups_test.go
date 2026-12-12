package main

import (
	"regexp"
	"testing"
)

func TestCaddyGroupsPatternMatchesWholeEntriesOnly(t *testing.T) {
	pattern := regexp.MustCompile(caddyGroupsPattern("application.vm-oci-probe.access", "nas_admin"))
	for groups, want := range map[string]bool{
		"nas_user":                                  false,
		"application.vm-oci-probe.access":           true,
		"nas_user|application.vm-oci-probe.access":  true,
		"application.vm-oci-probe.access|nas_user":  true,
		"application.vm-oci-probe.access-extra":     false,
		"applicationXvm-oci-probe.access":           false,
		"nas_user,application.vm-oci-probe.access":  false,
		"nas_user, application.vm-oci-probe.access": false,
		"x, nas_admin":                              false,
		"x|nas_admin":                               true,
		"nas_admin":                                 true,
		"nas_admins":                                false,
	} {
		if got := pattern.MatchString(groups); got != want {
			t.Errorf("%q: matched %v, want %v", groups, got, want)
		}
	}
}
