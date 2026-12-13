package syspath

import "testing"

func TestMemberPreservesEscapedUnitArguments(t *testing.T) {
	for _, name := range []string{"nas-protected.target", `data-local\x2dshare.mount`, "worker@node:42.service"} {
		member, err := NewMember(name)
		if err != nil || member.ArgString() != name {
			t.Errorf("NewMember(%q) = %q, %v", name, member.ArgString(), err)
		}
	}
	for _, name := range []string{"", "--all", "-x.service", "one two", "a/b", "a\nb", "a\x00b", "a*.service"} {
		if _, err := NewMember(name); err == nil {
			t.Errorf("accepted unsafe member %q", name)
		}
	}
}
