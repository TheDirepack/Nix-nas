package inputrule

import (
	"strings"
	"testing"
)

// The contracts say what is refused; these tables show that the values the
// appliance uses are accepted, and one refusal per branch.
func TestNames(t *testing.T) {
	label := strings.Repeat("a", 63)
	hash := strings.Repeat("0a", 20)
	mail := func(s string) bool { return Mail(s) }
	for name, c := range map[string]struct {
		accept func(string) bool
		good   []string
		bad    []string
	}{
		"revision": {Revision, []string{hash, strings.Repeat("0f", 32)}, []string{"", hash[1:], strings.ToUpper(hash), "g" + hash[1:]}},
		"uuid": {func(s string) bool { return UUID(s, LowerHex) }, []string{"01234567-89ab-cdef-0123-456789abcdef"},
			[]string{"", "01234567-89AB-cdef-0123-456789abcdef", "0123456-789ab-cdef-0123-456789abcdef"}},
		"service or target": {func(s string) bool { return Unit(s, ".service", ".target", ".target") },
			[]string{"a.service", "nas-v2-x@1.target"}, []string{"", "-a.service", ".service", "a.socket", "a", "a b.service", "a/b.service"}},
		"interface":  {Interface, []string{"eno1", "bond0.4", "a", "br_x-1"}, []string{"", ".", "..", "-a", "a/b", "abcdefghijklmnop"}},
		"file":       {func(s string) bool { return FileName(s, 8) }, []string{"a.pod", "...", "-"}, []string{"", ".", "..", "a/b", "123456789"}},
		"identity":   {Identity, []string{"_x", "alice.b-1", "1000"}, []string{"", "1a", "-a", "12345678901", "a b"}},
		"capability": {Capability, []string{"CAP_NET_ADMIN", "CAP_X2"}, []string{"", "CAP_", "CAP_x", "XCAP_A", "CAP_A B"}},
		"binary":     {Binary, []string{"/nix/store/a-b+1/bin/x.y"}, []string{"", "/", "a", "/a b", "/a/../b", "/a$"}},
		"dataset":    {Dataset, []string{"tank", "tank/apps/a.b:c%d"}, []string{"", "1a", "-a", "a//b", "a/", "a/..", "a/./b", "a@b", "a#b"}},
		"hostname": {Hostname, []string{"nas", "NAS.example.org", "a-b.c1", label + ".x"},
			[]string{"", "-a", "a-", "a..b", "a-.b", "a.-b", ".a", "a.", "a_b.c", "a b", label + "a", strings.Repeat("a.", 127)}},
		"line":     {Line, []string{"a b", "é"}, []string{"", "a\n", "\x00", "\x7f"}},
		"password": {BasicPassword, []string{"correct horse"}, []string{"", "a:b", "a\nb"}},
		"mail":     {mail, []string{"a@b.c", "a.b@c.d.e"}, []string{"", "a", "@b.c", "a@", "a@b", "a@.c", "a@b.", "a@b@c.d", "a b@c.d", "a@b\n.c"}},
		"device":   {DevicePath, []string{"/dev/disk/by-id/x"}, []string{"", "/dev", "/dev/", "/dev//a", "/dev/../a", "/etc/a", "dev/a"}},
		"decimal": {Decimal, []string{"0", "-1.5e+3", "1_0.", "1._", ".5", "+.5_0E1_0"},
			[]string{"", ".", "inf", "nan", "0x1", "1e", "1e+", "1ea", "_1", "1.2.3", "-", "1x", "._1"}},
		"version": {Version, []string{"0.61.2", "1.2.3-rc.1"}, []string{"", "a", "1", "1.", "1.2", "1.2.", "1.2.3-", "1.2.3+a", "1.2.3-a_b", "1x2.3"}},
		"number":  {NegativeNumber, []string{"-1", "-.5", "-1.5"}, []string{"", "-", "1", "-a", "-1.", "-1.5x"}},
	} {
		for _, s := range c.good {
			if !c.accept(s) {
				t.Errorf("%s refuses %q", name, s)
			}
		}
		for _, s := range c.bad {
			if c.accept(s) {
				t.Errorf("%s accepts %q", name, s)
			}
		}
	}
	if !HexTail("nv2vl0123abcd", "nv2vl", 8) || HexTail("nv2vl0123abcg", "nv2vl", 8) || HexTail("nv2xx0123abcd", "nv2vl", 8) {
		t.Error("HexTail does not read exactly the generated names")
	}
}

func TestClasses(t *testing.T) {
	for class, want := range map[Class]string{
		Digits: "09", LowerHex: "09af", Hex: "09afAF", HexHyphen: "09afAF-", Lower: "az", LowerHyphen: "az-", LowerDigits: "az09",
		Letters: "azAZ", LettersUnder: "azAZ_", Alnum: "azAZ09", AlnumUnder: "azAZ09_", UpperName: "AZ09_", ZoneBytes: "azAZ09_-",
		VersionBytes: "azAZ09.-", FileBytes: "azAZ09_.-", UserBytes: "azAZ09_.-@", NameBytes: "azAZ09_.-:", DatasetBytes: "azAZ09_.-:%",
		BinaryBytes: "azAZ09_.-/+", Class(-1): "",
	} {
		for _, b := range []byte("azAZafAF09gG_.-:@%/+ \x00\xc3") {
			// g and G stand for the letters between the listed bounds.
			listed := strings.IndexByte(want, b) >= 0 || (b == 'g' && strings.Contains(want, "az")) || (b == 'G' && strings.Contains(want, "AZ")) ||
				(strings.IndexByte("af", b) >= 0 && strings.Contains(want, "az")) || (strings.IndexByte("AF", b) >= 0 && strings.Contains(want, "AZ"))
			if member(class, b) != listed {
				t.Errorf("class %d, byte %q: %v", class, b, !listed)
			}
		}
	}
}

func TestSplits(t *testing.T) {
	if id, ok := Generated("nas-v2-net-demo.network", "nas-v2-net-", ".network"); !ok || id != "demo" {
		t.Errorf("Generated = %q, %v", id, ok)
	}
	for _, name := range []string{"nas-v2-net-.network", "nas-v2-net-A.network", "nas-v2-net-a.pod", "x"} {
		if id, ok := Generated(name, "nas-v2-net-", ".network"); ok {
			t.Errorf("Generated(%q) = %q", name, id)
		}
	}
	if slash, equals, ok := CDI("nvidia.com/gpu=GPU-1:0"); !ok || slash != 10 || equals != 14 {
		t.Errorf("CDI = %d, %d, %v", slash, equals, ok)
	}
	for _, name := range []string{"", "a/b", "a=b", "/b=c", "a/=c", "a/b=", "a/b=c/d", "a/b=c=d", "a//b=c", "a b/c=d"} {
		if _, _, ok := CDI(name); ok {
			t.Errorf("CDI accepts %q", name)
		}
	}
	for text, want := range map[string][2]int{
		"0": {10, 0}, "-12_3": {10, 1}, "0b10": {2, 2}, "+0o17": {8, 3}, "0xaF_": {16, 2}, "012": {10, 0},
		"": {}, "-": {}, "0x": {}, "0b2": {}, "0o8": {}, "0xg": {}, "1a": {}, "_1": {}, "a": {},
	} {
		if base, from, ok := Integer(text); ok != (want != [2]int{}) || base != want[0] || from != want[1] {
			t.Errorf("Integer(%q) = %d, %d, %v", text, base, from, ok)
		}
	}
	if inBase(3, '1') {
		t.Error("an unknown base has digits")
	}
}

func TestQuadletKeys(t *testing.T) {
	for _, text := range []string{
		"Network=host", "[Container]\nImage=x\n \t network = host\n", "a\r\nNETWORK=\n", "\u00a0Network=x", "\vNetwork=x", "Network\u0085=x",
		"Exec=a \\\nNetwork=x",
	} {
		if !Assigns(text, "Network", false) {
			t.Errorf("%q hides its Network key", text)
		}
	}
	for _, text := range []string{"", "# Network=x", "NetworkAlias=x", "XNetwork=x", "Exec=Network=x", "Network", "Netw=x"} {
		if Assigns(text, "Network", false) {
			t.Errorf("%q does not assign Network", text)
		}
	}
	if !Assigns("ProtectHome=no", "Protect", true) || Assigns("ProtectHome x=no", "Protect", true) || Assigns("ProtectHome=no", "Protect", false) {
		t.Error("open keys are not matched by their start")
	}
	if !HasSection("[Unit]\n [install] # x", "Install") || HasSection("#[Install]\n[Installer]\n[Inst", "Install") {
		t.Error("the Install section is not recognized")
	}
}

func TestSubstitutes(t *testing.T) {
	for text, want := range map[string]bool{
		"": false, "$": false, "$1": false, "$$A": false, "a$$$$B": false, "$A": true, "x${A}": true, "$$$_": true, "$ A": false, "{A}": false,
	} {
		if Substitutes(text) != want {
			t.Errorf("Substitutes(%q) = %v", text, !want)
		}
	}
}
