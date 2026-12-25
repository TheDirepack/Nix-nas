package firewalld

import (
	"fmt"
	"slices"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/appmodel"
	"github.com/TheDirepack/Nix-nas/go/internal/firewallrule"
	"github.com/TheDirepack/Nix-nas/go/internal/workloadrule"
)

// addInterfaces closes the bridge on which an application offers its interfaces
// to the host, except Podman's resolver, and to every other network.
func (projection *Projection) addInterfaces(id string) error {
	key := ":interfaces:" + id
	zone := objectName("z", key)
	if err := projection.addZone(id, zone, appmodel.InterfaceBridge(id)); err != nil {
		return err
	}
	host := projectedPolicy(objectName("h", key), "DROP", -50, zone, firewallrule.HostZone)
	host.Ports = [][2]string{{"53", "tcp"}, {"53", "udp"}}
	if err := projection.addPolicy(id, host); err != nil {
		return err
	}
	return projection.addPolicy(id, outboundPolicy(objectName("w", key), zone, nil, firewallrule.Reach(false, false)))
}

func nftSet(name, kind string, elements []string) string {
	slices.Sort(elements)
	body := ""
	if elements = slices.Compact(elements); len(elements) != 0 {
		body = "; elements = { " + strings.Join(elements, ", ") + " }"
	}
	return fmt.Sprintf("  set %s { type %s%s; }\n", name, kind, body)
}

// Connections renders the nftables table that filters the interface networks.
// Containers of one bridge exchange frames that firewalld does not see. The
// table is replaced in one step, and without flows it drops everything.
func Connections(flows []workloadrule.Flow) ([]byte, error) {
	var open, pairs, replies []string
	for _, flow := range flows {
		port, err := firewallrule.ParsePort(fmt.Sprint(flow.Port), flow.Protocol)
		if err != nil {
			return nil, err
		}
		from, to := fmt.Sprintf("%q", flow.From), fmt.Sprintf("%q", flow.To)
		open = append(open, fmt.Sprintf("%s . %s . %s . %d", from, to, port.Protocol, port.First))
		pairs = append(pairs, from+" . "+to, to+" . "+from)
		replies = append(replies, to+" . "+from)
	}
	const table = "table bridge nas-connections"
	return []byte(table + "\ndelete " + table + "\n" + table + " {\n" +
		nftSet("flows", "ifname . ifname . inet_proto . inet_service", open) +
		nftSet("pairs", "ifname . ifname", pairs) +
		nftSet("replies", "ifname . ifname", replies) +
		`  chain forward {
    type filter hook forward priority filter; policy accept;
    meta ibrname != "nv2i*" meta obrname != "nv2i*" accept
    ether type arp iifname . oifname @pairs accept
    ip version 4 iifname . oifname . ip protocol . th dport @flows accept
    iifname . oifname @replies ct state established,related accept
    counter drop
  }
}
`), nil
}
