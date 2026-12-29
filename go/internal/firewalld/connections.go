package firewalld

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/appmodel"
	"github.com/TheDirepack/Nix-nas/go/internal/firewallrule"
	"github.com/TheDirepack/Nix-nas/go/internal/workloadrule"
)

// addInterfaces closes the bridge on which an application offers its interfaces,
// or reaches its creations, to the host, except Podman's resolver, and to every
// other network. network is the ID or the CreationKey of the application.
func (projection *Projection) addInterfaces(id, network string) error {
	key := ":interfaces:" + network
	zone := objectName("z", key)
	if err := projection.addZone(id, zone, appmodel.InterfaceBridge(network)); err != nil {
		return err
	}
	host := projectedPolicy(objectName("h", key), "DROP", -50, zone, firewallrule.HostZone)
	host.Ports = [][2]string{{"53", "tcp"}, {"53", "udp"}}
	if err := projection.addPolicy(id, host); err != nil {
		return err
	}
	return projection.addPolicy(id, outboundPolicy(objectName("w", key), zone, nil, firewallrule.Reach(false, false)))
}

// No service ID starts with a colon.
const signInKey = ":sign-in"

var signInPolicy, signInZone = objectName("h", signInKey), objectName("z", signInKey)

// addSignIn opens the sign-in network to the doors that isolated containers
// need (Caddy's OIDC door and/or the Authentik LDAP outpost port) and closes
// everything else to them. The network has no route to another one, so no other
// connection can take this way.
func (projection *Projection) addSignIn(effective appmodel.Network) error {
	const owner = "_sign-in"
	oidcPort := ""
	needLDAP := false
	for id, signIn := range effective.Derived.SignIns {
		if !signIn.Isolated || !appmodel.Enabled(effective.Services[id].Enabled) {
			continue
		}
		switch signIn.SSO {
		case "oidc":
			_, public, err := signIn.Address()
			if err != nil {
				return fmt.Errorf("the sign-in of %q: %w", id, err)
			}
			oidcPort = public
		case "ldap":
			needLDAP = true
		}
	}
	if oidcPort == "" && !needLDAP {
		return nil
	}
	if err := projection.addZone(owner, signInZone, appmodel.SignInBridge); err != nil {
		return err
	}
	host := projectedPolicy(signInPolicy, "DROP", -50, signInZone, firewallrule.HostZone)
	if needLDAP {
		host.Ports = [][2]string{{strconv.Itoa(firewallrule.LDAPDoor()), "tcp"}}
	}
	if oidcPort != "" {
		host.ForwardPorts = [][3]string{{oidcPort, "tcp", strconv.Itoa(firewallrule.SignInDoor())}}
	}
	if err := projection.addPolicy(owner, host); err != nil {
		return err
	}
	return projection.addPolicy(owner, outboundPolicy(objectName("w", signInKey), signInZone, nil, firewallrule.Reach(false, false)))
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
