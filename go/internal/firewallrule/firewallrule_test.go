package firewallrule

import "testing"

func TestManagementIsExactlyTheZoneOwnedSet(t *testing.T) {
	owned := map[Port]bool{}
	for _, port := range ManagementPorts() {
		owned[port] = true
		if !Management(port.First, port.Protocol) || port.First != port.Last {
			t.Fatalf("%+v is listed but not management", port)
		}
	}
	for _, protocol := range []string{"tcp", "udp", "sctp", ""} {
		for port := 0; port <= 65536; port++ {
			if Management(port, protocol) != owned[Port{port, port, protocol}] {
				t.Fatalf("Management(%d, %q) disagrees with ManagementPorts", port, protocol)
			}
		}
	}
}

func TestClaimsManagement(t *testing.T) {
	for _, tc := range []struct {
		first, last int
		protocol    string
		want        bool
	}{
		{22, 22, "tcp", true},
		{22, 22, "udp", false},
		{1, 21, "tcp", false},
		{23, 79, "tcp", false},
		{20, 25, "tcp", true},
		{444, 5352, "udp", false},
		{444, 5353, "udp", true},
		{1, 65535, "udp", true},
		{443, 443, "udp", true},
		{8000, 9000, "tcp", false},
		{1, 65535, "sctp", false},
	} {
		if got := ClaimsManagement(tc.first, tc.last, tc.protocol); got != tc.want {
			t.Errorf("ClaimsManagement(%d, %d, %q) = %v", tc.first, tc.last, tc.protocol, got)
		}
	}
}

func TestParsePort(t *testing.T) {
	for _, tc := range []struct {
		raw, protocol string
		want          Port
	}{
		{"1", "tcp", Port{1, 1, "tcp"}},
		{"65535", "udp", Port{65535, 65535, "udp"}},
		{"8000-8010", "tcp", Port{8000, 8010, "tcp"}},
		{"22-22", "tcp", Port{22, 22, "tcp"}},
	} {
		got, err := ParsePort(tc.raw, tc.protocol)
		if err != nil || got != tc.want {
			t.Errorf("ParsePort(%q) = %+v, %v", tc.raw, got, err)
		}
	}
	for _, raw := range []string{"", "0", "022", "65536", "99999", "-1", "+1", "1-", "-1-2", "10-9", "1--2", "1-2-3", "1 ", " 1", "1/tcp", "0x16", "1-065535"} {
		if got, err := ParsePort(raw, "tcp"); err == nil {
			t.Errorf("ParsePort(%q) accepted as %+v", raw, got)
		}
	}
	if _, err := ParsePort("22", "sctp"); err == nil {
		t.Error("ParsePort accepted an unknown protocol")
	}
}

func admin() Policy {
	return Policy{Name: "nv2m0", Target: AdminTarget, Priority: AdminPriority, Ingress: "nas-lan", Egress: HostZone}
}

func TestAdmitAdmin(t *testing.T) {
	lan, err := AdmitAdmin(admin(), ManagementPorts(), nil)
	if err != nil || lan != "nas-lan" {
		t.Fatalf("canonical management policy refused: %q %v", lan, err)
	}
	reordered := ManagementPorts()
	reordered[0], reordered[1] = reordered[1], reordered[0]
	for name, tc := range map[string]struct {
		mutate   func(*Policy)
		ports    []Port
		forwards []Port
	}{
		"drop target":      {func(p *Policy) { p.Target = "DROP" }, ManagementPorts(), nil},
		"later priority":   {func(p *Policy) { p.Priority = -299 }, ManagementPorts(), nil},
		"not into host":    {func(p *Policy) { p.Egress = "ANY" }, ManagementPorts(), nil},
		"no ingress":       {func(p *Policy) { p.Ingress = "" }, ManagementPorts(), nil},
		"host ingress":     {func(p *Policy) { p.Ingress = HostZone }, ManagementPorts(), nil},
		"missing port":     {func(*Policy) {}, ManagementPorts()[:4], nil},
		"extra port":       {func(*Policy) {}, append(ManagementPorts(), Port{8080, 8080, "tcp"}), nil},
		"reordered ports":  {func(*Policy) {}, reordered, nil},
		"forwards a port":  {func(*Policy) {}, ManagementPorts(), []Port{{22, 22, "tcp"}}},
		"only ssh and web": {func(*Policy) {}, []Port{{22, 22, "tcp"}, {443, 443, "tcp"}}, nil},
	} {
		p := admin()
		tc.mutate(&p)
		if _, err := AdmitAdmin(p, tc.ports, tc.forwards); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestAdmitOther(t *testing.T) {
	listener := Policy{Name: "nv2i0", Target: "DROP", Priority: -50, Ingress: "nas-lan", Egress: HostZone}
	if err := AdmitOther("nas-lan", listener, []Port{{8080, 8080, "tcp"}}); err != nil {
		t.Fatal(err)
	}
	isolated := Policy{Name: "nv2h0", Target: "DROP", Priority: -50, Ingress: "nv2z0123456789ab", Egress: HostZone}
	if err := AdmitOther("nas-lan", isolated, nil); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		p        Policy
		forwards []Port
	}{
		"ties the management priority":   {Policy{Priority: AdminPriority, Ingress: "nas-lan", Egress: HostZone}, nil},
		"precedes the management policy": {Policy{Priority: -301, Ingress: "nv2zx", Egress: "nv2zy"}, nil},
		"redirects ssh":                  {listener, []Port{{22, 22, "tcp"}}},
		"redirects a range over https":   {listener, []Port{{400, 500, "tcp"}}},
		"redirects mdns":                 {listener, []Port{{5353, 5353, "udp"}}},
		"host policy from another zone":  {Policy{Priority: -50, Ingress: "public", Egress: HostZone}, nil},
	} {
		if err := AdmitOther("nas-lan", tc.p, tc.forwards); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
