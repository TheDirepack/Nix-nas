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
	if err := AdmitAdmin(admin(), "nas-lan", ManagementPorts(), nil, 0); err != nil {
		t.Fatalf("canonical management policy refused: %v", err)
	}
	reordered := ManagementPorts()
	reordered[0], reordered[1] = reordered[1], reordered[0]
	for name, tc := range map[string]struct {
		mutate    func(*Policy)
		lan       string
		ports     []Port
		forwards  []Port
		richRules int
	}{
		"drop target":         {func(p *Policy) { p.Target = "DROP" }, "nas-lan", ManagementPorts(), nil, 0},
		"later priority":      {func(p *Policy) { p.Priority = -299 }, "nas-lan", ManagementPorts(), nil, 0},
		"not into host":       {func(p *Policy) { p.Egress = "ANY" }, "nas-lan", ManagementPorts(), nil, 0},
		"no ingress":          {func(p *Policy) { p.Ingress = "" }, "nas-lan", ManagementPorts(), nil, 0},
		"host ingress":        {func(p *Policy) { p.Ingress = HostZone }, HostZone, ManagementPorts(), nil, 0},
		"public ingress":      {func(p *Policy) { p.Ingress = "public" }, "nas-lan", ManagementPorts(), nil, 0},
		"any ingress":         {func(p *Policy) { p.Ingress = "ANY" }, "nas-lan", ManagementPorts(), nil, 0},
		"v2 zone ingress":     {func(p *Policy) { p.Ingress = "nv2z0123456789ab" }, "nas-lan", ManagementPorts(), nil, 0},
		"no configured zone":  {func(p *Policy) { p.Ingress = "" }, "", ManagementPorts(), nil, 0},
		"missing port":        {func(*Policy) {}, "nas-lan", ManagementPorts()[:4], nil, 0},
		"extra port":          {func(*Policy) {}, "nas-lan", append(ManagementPorts(), Port{8080, 8080, "tcp"}), nil, 0},
		"reordered ports":     {func(*Policy) {}, "nas-lan", reordered, nil, 0},
		"forwards a port":     {func(*Policy) {}, "nas-lan", ManagementPorts(), []Port{{22, 22, "tcp"}}, 0},
		"carries a rich rule": {func(*Policy) {}, "nas-lan", ManagementPorts(), nil, 1},
		"only ssh and web":    {func(*Policy) {}, "nas-lan", []Port{{22, 22, "tcp"}, {443, 443, "tcp"}}, nil, 0},
	} {
		p := admin()
		tc.mutate(&p)
		if err := AdmitAdmin(p, tc.lan, tc.ports, tc.forwards, tc.richRules); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestAdmitOther(t *testing.T) {
	listener := Policy{Name: "nv2i0", Target: "DROP", Priority: -50, Ingress: "nas-lan", Egress: HostZone}
	if err := AdmitOther([]string{"nas-lan", "nas-vpn"}, listener, []Port{{8080, 8080, "tcp"}}, []Port{{8081, 8081, "tcp"}}); err != nil {
		t.Fatal(err)
	}
	isolated := Policy{Name: "nv2h0", Target: "DROP", Priority: -50, Ingress: "nv2z0123456789ab", Egress: HostZone}
	if err := AdmitOther([]string{"nas-lan", "nas-vpn"}, isolated, nil, []Port{{8080, 8080, "tcp"}, {8080, 8080, "udp"}}); err != nil {
		t.Fatal(err)
	}
	// An isolated workload may reach Caddy for single sign-on.
	if err := AdmitOther([]string{"nas-lan", "nas-vpn"}, isolated, []Port{{8443, 8443, "tcp"}}, []Port{{80, 80, "tcp"}, {443, 443, "tcp"}, {443, 443, "udp"}}); err != nil {
		t.Fatal(err)
	}
	// Ports inside a workload zone are the workload's own, not the appliance's.
	route := Policy{Name: "nv2r0", Target: "DROP", Priority: -50, Ingress: HostZone, Egress: "nv2z0123456789ab"}
	if err := AdmitOther([]string{"nas-lan", "nas-vpn"}, route, nil, []Port{{443, 443, "tcp"}, {1, 65535, "tcp"}}); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		p        Policy
		forwards []Port
		toHost   []Port
	}{
		"ties the management priority":    {Policy{Priority: AdminPriority, Ingress: "nas-lan", Egress: HostZone}, nil, nil},
		"precedes the management policy":  {Policy{Priority: -301, Ingress: "nv2zx", Egress: "nv2zy"}, nil, nil},
		"redirects ssh":                   {listener, []Port{{22, 22, "tcp"}}, nil},
		"redirects a range over https":    {listener, []Port{{400, 500, "tcp"}}, nil},
		"redirects mdns":                  {listener, []Port{{5353, 5353, "udp"}}, nil},
		"host policy from another zone":   {Policy{Priority: -50, Ingress: "public", Egress: HostZone}, nil, nil},
		"isolated zone opens host ssh":    {isolated, nil, []Port{{22, 22, "tcp"}}},
		"isolated zone opens host mdns":   {isolated, nil, []Port{{5353, 5353, "udp"}}},
		"isolated range over host ssh":    {isolated, nil, []Port{{20, 30, "tcp"}}},
		"forward target is host ssh":      {isolated, []Port{{8443, 8443, "tcp"}}, []Port{{22, 22, "tcp"}}},
		"rich rule opens every host port": {isolated, nil, []Port{{1, 65535, "udp"}}},
		"listener opens host http":        {listener, nil, []Port{{80, 80, "tcp"}}},
		"host quic":                       {listener, nil, []Port{{443, 443, "udp"}}},
	} {
		if err := AdmitOther([]string{"nas-lan", "nas-vpn"}, tc.p, tc.forwards, tc.toHost); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestClaimsSensitive(t *testing.T) {
	for _, tc := range []struct {
		first, last int
		protocol    string
		want        bool
	}{
		{22, 22, "tcp", true}, {1, 65535, "tcp", true}, {5353, 5353, "udp", true}, {5000, 6000, "udp", true},
		{22, 22, "udp", false}, {5353, 5353, "tcp", false}, {80, 80, "tcp", false}, {443, 443, "tcp", false},
		{443, 443, "udp", false}, {23, 5352, "tcp", false}, {23, 5352, "udp", false}, {22, 22, "sctp", false},
	} {
		if got := ClaimsSensitive(tc.first, tc.last, tc.protocol); got != tc.want {
			t.Errorf("ClaimsSensitive(%d, %d, %s) = %v", tc.first, tc.last, tc.protocol, got)
		}
	}
}
