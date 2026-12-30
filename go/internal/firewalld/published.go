package firewalld

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/appmodel"
	"github.com/TheDirepack/Nix-nas/go/internal/firewallrule"
)

// networkMark is what the zone of a network adds to its packets. It must match
// networkMark in modules/nas/config/network-firewall.nix.
func networkMark(id int) string { return fmt.Sprintf("0x%x0000000", id) }

// Published renders the nftables table that decides who reaches a published port
// of a container. firewalld and Netavark both accept every connection that Podman
// redirects, before they look at a zone. The zone of a network marks its packets,
// so a connection without a mark comes from an interface that nobody trusts.
//
// The LAN reaches every port that no application withholds from it, so also one
// of a container that an administrator started by hand. Other networks reach
// only the listeners that name them.
func Published(effective appmodel.Network) ([]byte, error) {
	open := map[string][]string{}
	var withheld []string
	for _, id := range effective.ServiceIDs() {
		service := effective.Services[id]
		policy, err := effective.Policy(service)
		if err != nil {
			return nil, err
		}
		if !appmodel.Enabled(service.Enabled) || policy.EffectiveMode() != "isolated" {
			continue
		}
		for _, name := range service.ListenerIDs() {
			listener := service.Listeners[name]
			port, err := listener.Port()
			if err != nil {
				return nil, err
			}
			element := listener.Protocol + " . " + port
			if !listener.OpenOn(appmodel.LAN) {
				withheld = append(withheld, element)
			}
			for network := range effective.Derived.Networks {
				if listener.OpenOn(network) {
					open[network] = append(open[network], element)
				}
			}
		}
	}
	const table = "table inet nas-published"
	const kind, port = "inet_proto . inet_service; flags interval", "meta l4proto . ct original proto-dst"
	var sets, rules strings.Builder
	sets.WriteString(nftSet("withheld", kind, withheld))
	admit := func(id int, condition string) {
		fmt.Fprintf(&rules, "    meta mark & 0xf0000000 == %s %s %s accept\n", networkMark(id), port, condition)
	}
	admit(firewallrule.LANID, "!= @withheld")
	for _, name := range slices.Sorted(maps.Keys(effective.Derived.Networks)) {
		id := effective.Derived.Networks[name].ID
		set := fmt.Sprintf("network-%d", id)
		sets.WriteString(nftSet(set, kind, open[name]))
		admit(id, "@"+set)
	}
	// The VRF aggregates VLAN traffic, so this exception still covers every port of an application VRF.
	return []byte(table + "\ndelete " + table + "\n" + table + " {\n" + sets.String() + `  chain forward {
    type filter hook forward priority filter; policy accept;
    ct state != new accept
    ct status & dnat != dnat accept
    iifname "nv2vrf*" meta iifkind "vrf" accept
` + rules.String() + `    counter drop
  }
}
`), nil
}
