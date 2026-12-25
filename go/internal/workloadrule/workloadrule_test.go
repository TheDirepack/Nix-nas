package workloadrule

import (
	"fmt"
	"testing"
)

func TestResource(t *testing.T) {
	for _, c := range []struct {
		name                        string
		scope, template, stateClass string
		backup                      bool
		consistency                 string
		dataset                     bool
		want                        ResourceFault
	}{
		{"system", "system", "", "authoritative", true, "filesystem", false, ResourceOK},
		{"user template", "user", "/srv/{user}/data", "derived", false, "filesystem", false, ResourceOK},
		{"template at the start", "user", "{user}", "derived", false, "filesystem", false, ResourceOK},
		{"user template missing", "user", "/srv/data", "derived", false, "filesystem", false, ResourceTemplate},
		{"user template truncated", "user", "/srv/{user", "derived", false, "filesystem", false, ResourceTemplate},
		{"user template for instance", "instance", "/srv/{user}", "derived", false, "filesystem", false, ResourceTemplate},
		{"instance template", "instance", "/srv/{instance}", "derived", false, "filesystem", false, ResourceOK},
		{"instance template truncated", "instance", "/srv/{instanc}", "derived", false, "filesystem", false, ResourceTemplate},
		{"instance for user", "user", "/srv/{instance}", "derived", false, "filesystem", false, ResourceTemplate},
		{"empty template", "instance", "", "derived", false, "filesystem", false, ResourceTemplate},
		{"cache backed up", "system", "", "cache", true, "filesystem", false, ResourceBackupClass},
		{"ephemeral backed up", "system", "", "ephemeral", true, "filesystem", false, ResourceBackupClass},
		{"cache not backed up", "system", "", "cache", false, "filesystem", false, ResourceOK},
		{"snapshot without dataset", "system", "", "authoritative", true, "zfs-snapshot", false, ResourceBackupConsistency},
		{"snapshot with dataset", "system", "", "authoritative", true, "zfs-snapshot", true, ResourceOK},
		{"template before backup", "user", "", "cache", true, "zfs-snapshot", false, ResourceTemplate},
		{"class before consistency", "system", "", "cache", true, "zfs-snapshot", false, ResourceBackupClass},
	} {
		if got := Resource(c.scope, c.template, c.stateClass, c.backup, c.consistency, c.dataset); got != c.want {
			t.Errorf("%s: %d, want %d", c.name, got, c.want)
		}
	}
}

func TestAttach(t *testing.T) {
	mounts := []string{"/a", "/b"}
	for _, c := range []struct {
		name, runtime, mount string
		target, tag          bool
		want                 AttachFault
	}{
		{"new mount", "oci", "/c", false, false, AttachOK},
		{"nested mount", "oci", "/a/c", false, false, AttachOK},
		{"repeated mount", "oci", "/a", false, false, AttachConflict},
		{"repeated before target", "compose", "/b", false, false, AttachConflict},
		{"compose without target", "compose", "/c", false, false, AttachTarget},
		{"compose with target", "compose", "/c", true, false, AttachOK},
		{"vm without tag", "vm", "/c", false, false, AttachVMTag},
		{"vm with tag", "vm", "/c", false, true, AttachOK},
	} {
		if got := Attach(c.runtime, mounts, c.mount, c.target, c.tag); got != c.want {
			t.Errorf("%s: %d, want %d", c.name, got, c.want)
		}
	}
	if Attach("oci", nil, "/a", false, false) != AttachOK {
		t.Error("the first mount is always new")
	}
}

func TestSmallRules(t *testing.T) {
	if CredentialFile("file", false) || !CredentialFile("file", true) || !CredentialFile("environment-file", false) ||
		!CredentialFile("native-reference", false) {
		t.Error("CredentialFile")
	}
	if ComposeTarget("compose", false) || !ComposeTarget("compose", true) || !ComposeTarget("oci", false) {
		t.Error("ComposeTarget")
	}
	for unit, want := range map[string]bool{
		"a.service": true, "a.timer": false, "a.target": true, "a.path": false, "a.socket": true, "a.mount": false,
		"a.slice": false, "a": false, "": false, "-a.service": false, "a b.service": false, "a/b.service": false,
		".service": false, "a.service.d": false,
	} {
		if got := Unit(unit); got != want {
			t.Errorf("Unit(%q) = %v, want %v", unit, got, want)
		}
	}
}

func TestListener(t *testing.T) {
	for _, c := range []struct {
		name        string
		single      bool
		first, last int
		target      bool
		protocol    string
		want        ListenerFault
	}{
		{"high port", true, 8080, 8080, false, "tcp", ListenerOK},
		{"remapped port", true, 8080, 8080, true, "tcp", ListenerOK},
		{"range", false, 8000, 8010, false, "tcp", ListenerOK},
		{"one port range", false, 8000, 8000, false, "udp", ListenerOK},
		{"inverted range", false, 9000, 8000, false, "tcp", ListenerRange},
		{"remapped range", false, 8000, 8001, true, "tcp", ListenerTargetPort},
		{"inverted before remap", false, 9000, 8000, true, "tcp", ListenerRange},
		{"ssh", true, 22, 22, false, "tcp", ListenerReserved},
		{"http", true, 80, 80, false, "tcp", ListenerReserved},
		{"https", true, 443, 443, false, "tcp", ListenerReserved},
		{"quic", true, 443, 443, false, "udp", ListenerReserved},
		{"mdns", true, 5353, 5353, false, "udp", ListenerReserved},
		{"udp ssh port", true, 22, 22, false, "udp", ListenerOK},
		{"tcp mdns port", true, 5353, 5353, false, "tcp", ListenerOK},
		{"range over ssh", false, 1, 1024, false, "tcp", ListenerReserved},
		{"range ending at https", false, 400, 443, false, "tcp", ListenerReserved},
		{"range starting at mdns", false, 5353, 6000, false, "udp", ListenerReserved},
		{"range just below ssh", false, 1, 21, false, "tcp", ListenerOK},
		{"remapped onto management", true, 8443, 8443, true, "tcp", ListenerOK},
		{"unknown protocol", true, 8080, 8080, false, "sctp", ListenerProtocol},
		{"zero port", true, 0, 0, false, "tcp", ListenerRange},
		{"port above maximum", false, 65535, 65536, false, "udp", ListenerRange},
		{"maximum port", true, 65535, 65535, false, "udp", ListenerOK},
		{"single port with different endpoints", true, 9000, 9001, true, "tcp", ListenerRange},
		{"single port with an inverted range", true, 9000, 8000, false, "tcp", ListenerRange},
		{"single management port with an inverted range", true, 443, 22, false, "tcp", ListenerRange},
	} {
		if got := Listener(c.single, c.first, c.last, c.target, c.protocol); got != c.want {
			t.Errorf("%s: %d, want %d", c.name, got, c.want)
		}
	}
}

func TestNetwork(t *testing.T) {
	type in struct {
		profile, network, known, vlan bool
		mode                          string
		bridge, session, endpoints    bool
	}
	for _, c := range []struct {
		name string
		in   in
		want NetworkFault
	}{
		{"host native", in{mode: "host"}, NetworkOK},
		{"no policy", in{}, NetworkOK},
		{"isolated container", in{mode: "isolated", bridge: true}, NetworkOK},
		{"isolated container with vlan", in{vlan: true, mode: "isolated", bridge: true}, NetworkOK},
		{"known profile", in{profile: true, known: true, mode: "host"}, NetworkOK},
		{"profile and network", in{profile: true, network: true, known: true, mode: "host"}, NetworkBoth},
		{"unknown profile", in{profile: true, mode: "host"}, NetworkUnknownProfile},
		{"both before unknown", in{profile: true, network: true, mode: "host"}, NetworkBoth},
		{"vlan on host", in{vlan: true, mode: "host", bridge: true}, NetworkVLAN},
		{"vlan without mode", in{vlan: true, bridge: true}, NetworkVLAN},
		{"vlan on none", in{vlan: true, mode: "none", bridge: true}, NetworkVLAN},
		{"vlan native", in{vlan: true, mode: "isolated"}, NetworkVLANRuntime},
		{"isolated native", in{mode: "isolated"}, NetworkIsolatedRuntime},
		{"isolated session", in{mode: "isolated", session: true, bridge: true}, NetworkOK},
		{"isolated session native", in{mode: "isolated", session: true}, NetworkOK},
		{"isolated session with endpoints", in{mode: "isolated", session: true, bridge: true, endpoints: true}, NetworkSessionEndpoints},
		{"host session with endpoints", in{mode: "host", session: true, endpoints: true}, NetworkOK},
		{"isolated daemon with endpoints", in{mode: "isolated", bridge: true, endpoints: true}, NetworkOK},
	} {
		got := Network(c.in.profile, c.in.network, c.in.known, c.in.vlan, c.in.mode, c.in.bridge, c.in.session, c.in.endpoints)
		if got != c.want {
			t.Errorf("%s: %d, want %d", c.name, got, c.want)
		}
	}
	for runtime, want := range map[string]bool{"oci": true, "python": true, "quadlet": true, "compose": true, "vm": false, "systemd": false, "": false} {
		if ManagedBridge(true, runtime) != want || ManagedBridge(false, runtime) {
			t.Errorf("ManagedBridge(%q)", runtime)
		}
	}
	if !ProfileVLAN(false, "host") || !ProfileVLAN(true, "isolated") || ProfileVLAN(true, "host") || ProfileVLAN(true, "") {
		t.Error("ProfileVLAN")
	}
}

func TestAccelerator(t *testing.T) {
	for _, c := range []struct {
		name, runtime, mode, device string
		target                      bool
		want                        AcceleratorFault
	}{
		{"vm passthrough", "vm", "passthrough", "pci:0000:01:00.0", false, AcceleratorOK},
		{"vm shared", "vm", "shared", "pci:0000:01:00.0", false, AcceleratorPassthrough},
		{"vm without device", "vm", "passthrough", "", false, AcceleratorPassthrough},
		{"vm with a device node", "vm", "passthrough", "/dev/dri/card0", false, AcceleratorPassthrough},
		{"vm short selector", "vm", "passthrough", "pci", false, AcceleratorPassthrough},
		{"vm bare prefix", "vm", "passthrough", "pci:", false, AcceleratorPassthrough},
		{"vm prefix only text", "vm", "passthrough", "pci:anything", false, AcceleratorPassthrough},
		{"vm lowercase hex", "vm", "passthrough", "pci:00ab:0c:1f.7", false, AcceleratorOK},
		{"vm uppercase hex", "vm", "passthrough", "pci:00AB:0C:1F.7", false, AcceleratorOK},
		{"vm function eight", "vm", "passthrough", "pci:0000:01:00.8", false, AcceleratorPassthrough},
		{"vm non-hex domain", "vm", "passthrough", "pci:000g:01:00.0", false, AcceleratorPassthrough},
		{"vm non-hex bus", "vm", "passthrough", "pci:0000:0g:00.0", false, AcceleratorPassthrough},
		{"vm non-hex slot", "vm", "passthrough", "pci:0000:01:0g.0", false, AcceleratorPassthrough},
		{"vm wrong separator", "vm", "passthrough", "pci:0000:01:00:0", false, AcceleratorPassthrough},
		{"vm short domain", "vm", "passthrough", "pci:000:01:00.0", false, AcceleratorPassthrough},
		{"vm trailing text", "vm", "passthrough", "pci:0000:01:00.0x", false, AcceleratorPassthrough},
		{"vm missing colon", "vm", "passthrough", "pci-0000:01:00.0xx", false, AcceleratorPassthrough},
		{"vm selector without colon", "vm", "passthrough", "pci-0", false, AcceleratorPassthrough},
		{"oci shared", "oci", "shared", "", false, AcceleratorOK},
		{"oci unknown mode", "oci", "unknown", "", false, AcceleratorMode},
		{"oci absent mode", "oci", "", "", false, AcceleratorMode},
		{"oci passthrough", "oci", "passthrough", "pci:0000:01:00.0", false, AcceleratorMode},
		{"compose without target", "compose", "shared", "", false, AcceleratorTarget},
		{"compose with target", "compose", "shared", "", true, AcceleratorOK},
		{"compose passthrough", "compose", "passthrough", "", true, AcceleratorMode},
		{"compose target first", "compose", "passthrough", "", false, AcceleratorTarget},
	} {
		if got := Accelerator(c.runtime, c.mode, c.device, c.target); got != c.want {
			t.Errorf("%s: %d, want %d", c.name, got, c.want)
		}
	}
}

func TestWorkload(t *testing.T) {
	for _, c := range []struct {
		name                       string
		kind                       string
		onDemand, activation, idle bool
		schedules                  int
		runtime                    string
		want                       WorkloadFault
	}{
		{"persistent daemon", "daemon", false, true, false, -1, "exec", WorkloadOK},
		{"daemon with empty schedules", "daemon", false, false, false, 0, "exec", WorkloadOK},
		{"on-demand daemon", "daemon", true, true, true, -1, "exec", WorkloadOK},
		{"on-demand without idle", "daemon", true, true, false, -1, "exec", WorkloadIdle},
		{"daemon with schedules", "daemon", false, false, false, 1, "exec", WorkloadSchedules},
		{"idle before schedules", "daemon", true, true, false, 1, "exec", WorkloadIdle},
		{"job", "job", false, false, false, 2, "exec", WorkloadOK},
		{"job with activation", "job", false, true, false, 0, "exec", WorkloadJob},
		{"job with idle", "job", false, false, true, 0, "exec", WorkloadJob},
		{"session", "session", false, false, false, -1, "oci", WorkloadOK},
		{"session with activation", "session", false, true, false, -1, "oci", WorkloadSession},
		{"session with idle", "session", false, false, true, -1, "oci", WorkloadSession},
		{"session with empty schedules", "session", false, false, false, 0, "oci", WorkloadSession},
		{"session on exec", "session", false, false, false, -1, "exec", WorkloadRuntime},
		{"fields before runtime", "session", false, true, false, -1, "exec", WorkloadSession},
		{"unknown kind", "other", true, true, true, 3, "exec", WorkloadKind},
		{"empty kind", "", false, false, false, -1, "exec", WorkloadKind},
	} {
		if got := Workload(c.kind, c.onDemand, c.activation, c.idle, c.schedules, c.runtime); got != c.want {
			t.Errorf("%s: %d, want %d", c.name, got, c.want)
		}
	}
}

func TestDependency(t *testing.T) {
	earlier := []string{"db"}
	type in struct {
		id, target               string
		known, enabled, targetOn bool
		condition, kind          string
		ready                    bool
	}
	for _, c := range []struct {
		name string
		in   in
		want DependencyFault
	}{
		{"started", in{"web", "cache", true, true, true, "started", "daemon", false}, DependencyOK},
		{"ready", in{"web", "cache", true, true, true, "ready", "daemon", true}, DependencyOK},
		{"completed", in{"web", "cache", true, true, true, "completed", "job", false}, DependencyOK},
		{"disabled depends on disabled", in{"web", "cache", true, false, false, "started", "daemon", false}, DependencyOK},
		{"self", in{"web", "web", true, true, true, "started", "daemon", false}, DependencySelf},
		{"duplicate", in{"web", "db", true, true, true, "started", "daemon", false}, DependencyDuplicate},
		{"unknown", in{"web", "cache", false, true, true, "started", "", false}, DependencyUnknown},
		{"disabled", in{"web", "cache", true, true, false, "started", "daemon", false}, DependencyDisabled},
		{"completed daemon", in{"web", "cache", true, true, true, "completed", "daemon", false}, DependencyCondition},
		{"ready job", in{"web", "cache", true, true, true, "ready", "job", true}, DependencyCondition},
		{"ready without probes", in{"web", "cache", true, true, true, "ready", "daemon", false}, DependencyCondition},
		{"self before duplicate", in{"db", "db", true, true, true, "started", "daemon", false}, DependencySelf},
		{"duplicate before unknown", in{"web", "db", false, true, true, "started", "daemon", false}, DependencyDuplicate},
		{"unknown before disabled", in{"web", "cache", false, true, false, "started", "daemon", false}, DependencyUnknown},
		{"unknown condition", in{"web", "cache", true, true, true, "stopped", "daemon", true}, DependencyCondition},
		{"empty condition", in{"web", "cache", true, true, true, "", "daemon", true}, DependencyCondition},
		{"disabled before condition", in{"web", "cache", true, true, false, "completed", "daemon", false}, DependencyDisabled},
	} {
		i := c.in
		if got := Dependency(i.id, i.target, earlier, i.known, i.enabled, i.targetOn, i.condition, i.kind, i.ready); got != c.want {
			t.Errorf("%s: %d, want %d", c.name, got, c.want)
		}
	}
}

func TestGrants(t *testing.T) {
	for class, want := range map[string]struct{ unit, container, isolated string }{
		"bind-low-ports":     {"[CAP_NET_BIND_SERVICE]", "[CAP_NET_BIND_SERVICE]", "[CAP_NET_BIND_SERVICE]"},
		"lock-memory":        {"[CAP_IPC_LOCK]", "[CAP_IPC_LOCK]", "[CAP_IPC_LOCK]"},
		"realtime":           {"[CAP_SYS_NICE]", "[CAP_SYS_NICE]", "[CAP_SYS_NICE]"},
		"own-files":          {"[]", "[CAP_CHOWN CAP_DAC_OVERRIDE CAP_FOWNER CAP_FSETID]", "[CAP_CHOWN CAP_DAC_OVERRIDE CAP_FOWNER CAP_FSETID]"},
		"switch-user":        {"[]", "[CAP_KILL CAP_SETGID CAP_SETUID]", "[CAP_KILL CAP_SETGID CAP_SETUID]"},
		"administer-network": {"[]", "[]", "[CAP_NET_ADMIN CAP_NET_RAW]"},
		"nested-sandbox":     {"[]", "[CAP_SYS_CHROOT]", "[CAP_SYS_CHROOT]"},
		"CAP_CHOWN":          {"[]", "[]", "[]"},
	} {
		for _, c := range []struct {
			container, isolated bool
			want                string
		}{{false, false, want.unit}, {false, true, want.unit}, {true, false, want.container}, {true, true, want.isolated}} {
			names, ok := Grants(class, c.container, c.isolated, false)
			if fmt.Sprint(names) != c.want || ok != (c.want != "[]") {
				t.Errorf("Grants(%q, %t, %t) = %v, %t, want %s", class, c.container, c.isolated, names, ok, c.want)
			}
		}
	}
}

func TestGrantsInAUserNamespace(t *testing.T) {
	for class, want := range map[string]struct{ host, isolated int }{
		"bind-low-ports": {0, 1}, "lock-memory": {0, 0}, "realtime": {0, 0},
		"own-files": {4, 4}, "switch-user": {3, 3}, "administer-network": {0, 2}, "nested-sandbox": {1, 1},
	} {
		host, _ := Grants(class, true, false, true)
		isolated, _ := Grants(class, true, true, true)
		if len(host) != want.host || len(isolated) != want.isolated {
			t.Errorf("%s: %v on the host network, %v on its own", class, host, isolated)
		}
	}
}

func TestPythonIdentity(t *testing.T) {
	for _, c := range []struct {
		uid, gid     int
		writes, want bool
	}{
		{1500, 1500, true, true}, {Nobody, Nobody, false, true}, {1500, Nobody, true, true},
		{Nobody, 1500, true, false}, {0, 1500, false, false}, {1500, 0, false, false}, {-1, 1, false, false},
	} {
		if got := PythonIdentity(c.uid, c.gid, c.writes); got != c.want {
			t.Errorf("PythonIdentity(%d, %d, %v) = %v", c.uid, c.gid, c.writes, got)
		}
	}
}

func TestUnit(t *testing.T) {
	for unit, want := range map[string]bool{
		"demo.service": true, "demo.timer": false, "tank.mount": false, "zfs.target": false, "nscd.service": false, "demo@x.service": true, "copyparty.service": true, "vaultwarden.service": true, "syncthing.service": true,
		"authentik.service": false, "nas-cockpit-sso.service": false, "libvirtd.service": false, "nas-zfs-mount-guard.service": false,
		"podman-nut-webgui.service": true, "nas-metrics.service": false, "grafana.service": false,
		"restic-backups-nas-boot-system.service": false, "NetworkManager.service": false,
		"demo.slice": false, "demo": false, "": false, "-demo.service": false, ".demo.service": false, "de mo.service": false,
		"sshd.service": false, "sshd.socket": false, "sshd@1.service": false, "caddy.service": false, "firewalld.service": false,
		"nftables.service": false, "systemd-logind.service": false, "systemd-networkd.socket": false, "dbus.service": false,
		"multi-user.target": false, "network-online.target": false, "network.target": false, "getty@tty1.service": false,
		"cockpit-ws.service": false, "cockpit.socket": false, "nas-cockpit-sso.socket": false, "postgresql.service": false, "podman.service": false,
		"authentik-worker.service": false, "authentik-migrate.service": false, "nas-authentik-blueprints.service": false,
		"nas-unlock-api.service": false, "nas-protected-services.target": false, "nas-managed-services-reconcile.service": false,
		"nas-setup-api.service": false, "nas-bootstrap-runtime-select.service": false, "nas-first-start.service": false,
		"nas-caddy-bootstrap.service": false, "nas-firewall-baseline.service": false, "nas-management-network-guard.service": false,
		"nas-installation-input-validation.service": false, "nas-containers-storage-check.service": false,
		"nas-copyparty-share-root.service": false, "nas-alertmanager-ntfy-config.service": false, "nas-operation-probe.service": false,
		"nas-identity-bootstrap.service": false, "nas-zfs-unlock.service": false, "nas-secrets-activate.service": false,
		"nas-setup.service": false, "zfs-import.target": false, "user@1000.service": false, "init.scope": false,
		"nas-v2-demo.service": false, "nas-v2-timer-demo-0.timer": false,
	} {
		if got := Unit(unit); got != want {
			t.Errorf("Unit(%q) = %v", unit, got)
		}
	}
}

func TestOwned(t *testing.T) {
	for unit, want := range map[string]bool{
		"demo.service": true, "authentik.service": false, "nas-v2-demo.service": true, "nas-v2-demo.target": true,
		"nas-v2-timer-demo-0.timer": true, "nas-v2-ready-demo.service": true,
		"sshd.service": false, "caddy.service": false, "nas-protected-services.target": false, "nas-unlock-api.service": false,
		"systemd-logind.service": false, "": false, "nas-v2-.slice": false, "nas-v2-bad name.service": false, "demo.slice": false,
	} {
		if got := Owned(unit); got != want {
			t.Errorf("Owned(%q) = %v", unit, got)
		}
	}
}

func TestPortClaims(t *testing.T) {
	claims := []PortClaim{{Protocol: "tcp", First: 10, Last: 20}, {Protocol: "udp", First: 30, Last: 30}}
	for _, c := range []struct {
		protocol    string
		first, last int
		want        int
	}{
		{"tcp", 20, 25, 0}, {"tcp", 5, 10, 0}, {"tcp", 12, 13, 0}, {"tcp", 1, 99, 0}, {"tcp", 21, 40, -1}, {"udp", 10, 29, -1}, {"udp", 30, 30, 1},
	} {
		if got := Overlap(claims, PortClaim{Protocol: c.protocol, First: c.first, Last: c.last}); got != c.want {
			t.Errorf("Overlap(%v) = %d", c, got)
		}
	}
}

func TestOrdered(t *testing.T) {
	edges := []Edge{{Service: 1, Target: 0}, {Service: 2, Target: 1}}
	for _, c := range []struct {
		rank []int
		want int
	}{{[]int{0, 1, 2}, -1}, {[]int{2, 1, 0}, 0}, {[]int{0, 1, 1}, 1}, {[]int{-1, 1, 2}, 0}, {[]int{0, 1}, 1}} {
		if got := Ordered(c.rank, edges); got != c.want {
			t.Errorf("Ordered(%v) = %d, want %d", c.rank, got, c.want)
		}
	}
}
