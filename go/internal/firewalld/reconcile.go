// Package firewalld derives the zones and policies of the applications and applies them.
package firewalld

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/firewallrule"
	"github.com/TheDirepack/Nix-nas/go/internal/inputrule"
	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
	"github.com/TheDirepack/Nix-nas/go/internal/nativerule"
	"github.com/TheDirepack/Nix-nas/go/internal/outcome"
	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
)

type nativeObject struct {
	kind, name      string
	ingress, egress string
	// config is the content of the object's file for firewalld.
	config          any
	policy          firewallrule.Policy
	ports, forwards []firewallrule.Port
	// toHost is every port the policy opens or redirects to: ordinary ports,
	// forward targets and rich-rule ports (all ports when a rule names none).
	toHost    []firewallrule.Port
	richRules int
}

func validPort(port, protocol string) bool {
	_, err := firewallrule.ParsePort(port, protocol)
	return err == nil
}

type richFirewallRule struct {
	Action      string  `json:"action"`
	Family      string  `json:"family"`
	Destination string  `json:"destination"`
	Port        *string `json:"port"`
	Protocol    *string `json:"protocol"`
}

func (rule richFirewallRule) config() (firewallRuleXML, error) {
	prefix, err := netip.ParsePrefix(rule.Destination)
	addr := prefix.Addr()
	if err != nil {
		addr, err = netip.ParseAddr(rule.Destination)
	}
	family := "ipv6"
	if addr.Is4() {
		family = "ipv4"
	}
	if err != nil || addr.Zone() != "" || rule.Family != family {
		return firewallRuleXML{}, errors.New("invalid native rich-rule destination or family")
	}
	config := firewallRuleXML{Family: family, Destination: firewallAddressXML{rule.Destination}}
	// A destination that an application lists wins over the range that holds it.
	switch rule.Action {
	case "accept":
		config.Priority, config.Accept = -10, &struct{}{}
	case "drop":
		config.Priority, config.Drop = -5, &struct{}{}
	default:
		return firewallRuleXML{}, errors.New("invalid native rich-rule action")
	}
	if (rule.Port == nil) != (rule.Protocol == nil) {
		return firewallRuleXML{}, errors.New("invalid native rich-rule port")
	}
	if rule.Port != nil {
		if !validPort(*rule.Port, *rule.Protocol) {
			return firewallRuleXML{}, errors.New("invalid native rich-rule port")
		}
		config.Port = &firewallPortXML{Port: *rule.Port, Protocol: *rule.Protocol}
	}
	return config, nil
}

func strictFirewallObject(raw json.RawMessage, value any) error {
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.DisallowUnknownFields()
	return decoder.Decode(value)
}

func parseFirewallObject(raw json.RawMessage) (nativeObject, error) {
	var header struct {
		Kind, Name string
	}
	if err := json.Unmarshal(raw, &header); err != nil {
		return nativeObject{}, err
	}
	if !nativerule.OwnsFirewallObject(header.Name) {
		return nativeObject{}, errors.New("outside the V2 ownership namespace")
	}
	result := nativeObject{kind: header.Kind, name: header.Name}
	switch header.Kind {
	case "zone":
		var zone struct{ Kind, Name, Interface string }
		if err := strictFirewallObject(raw, &zone); err != nil {
			return nativeObject{}, err
		}
		if header.Name[3] != 'z' || (!inputrule.HexTail(zone.Interface, "nv2", 11) && !inputrule.HexTail(zone.Interface, "nv2i", 11) &&
			(header.Name != defaultNetworkZone || zone.Interface != defaultNetworkBridge)) {
			return nativeObject{}, errors.New("invalid projected native zone")
		}
		result.config = firewallZoneXML{Interface: firewallNameXML{zone.Interface}}
		return result, nil
	case "policy":
		if header.Name[3] == 'z' {
			return nativeObject{}, errors.New("invalid projected native policy")
		}
		return parseFirewallPolicy(raw, result)
	default:
		return nativeObject{}, errors.New("invalid native firewall object kind")
	}
}

func parseFirewallPolicy(raw json.RawMessage, result nativeObject) (nativeObject, error) {
	var policy struct {
		Kind, Name, Target, Ingress, Egress string
		Priority                            int
		Ports, ForwardPorts                 [][]string
		RichRules                           []json.RawMessage
	}
	if err := strictFirewallObject(raw, &policy); err != nil {
		return nativeObject{}, err
	}
	if policy.Priority == 0 || policy.Priority < -32767 || policy.Priority > 32767 ||
		(policy.Target != "ACCEPT" && policy.Target != "DROP" && policy.Target != "CONTINUE") {
		return nativeObject{}, errors.New("invalid policy target or priority")
	}
	if !SafeZone(policy.Ingress) || !SafeZone(policy.Egress) {
		return nativeObject{}, errors.New("unsafe projected policy zone")
	}
	if policy.Ports == nil || policy.ForwardPorts == nil || policy.RichRules == nil {
		return nativeObject{}, errors.New("invalid native policy collections")
	}
	result.ingress, result.egress = policy.Ingress, policy.Egress
	result.policy = firewallrule.Policy{Name: policy.Name, Target: policy.Target, Ingress: policy.Ingress, Egress: policy.Egress, Priority: policy.Priority}
	config := firewallPolicyXML{
		Target: policy.Target, Priority: policy.Priority,
		Ingress: firewallNameXML{policy.Ingress}, Egress: firewallNameXML{policy.Egress},
	}
	for _, item := range policy.Ports {
		if len(item) != 2 {
			return nativeObject{}, errors.New("invalid native policy port")
		}
		port, err := firewallrule.ParsePort(item[0], item[1])
		if err != nil {
			return nativeObject{}, errors.New("invalid native policy port")
		}
		result.ports = append(result.ports, port)
		result.toHost = append(result.toHost, port)
	}
	config.Ports = joinedPorts(result.ports)
	for _, item := range policy.ForwardPorts {
		if len(item) != 3 || !validPort(item[2], item[1]) {
			return nativeObject{}, errors.New("invalid native forward port")
		}
		port, err := firewallrule.ParsePort(item[0], item[1])
		if err != nil {
			return nativeObject{}, errors.New("invalid native forward port")
		}
		target, err := firewallrule.ParsePort(item[2], item[1])
		if err != nil {
			return nativeObject{}, errors.New("invalid native forward port")
		}
		result.forwards = append(result.forwards, port)
		result.toHost = append(result.toHost, target)
		config.Forwards = append(config.Forwards, firewallPortXML{Port: item[0], Protocol: item[1], ToPort: item[2]})
	}
	for _, rawRule := range policy.RichRules {
		var rule richFirewallRule
		if err := strictFirewallObject(rawRule, &rule); err != nil {
			return nativeObject{}, err
		}
		ruleConfig, err := rule.config()
		if err != nil {
			return nativeObject{}, err
		}
		config.Rules = append(config.Rules, ruleConfig)
		result.richRules++
		if ruleConfig.Drop != nil {
			continue
		}
		if rule.Port == nil {
			result.toHost = append(result.toHost, firewallrule.Port{First: 1, Last: 65535, Protocol: "tcp"}, firewallrule.Port{First: 1, Last: 65535, Protocol: "udp"})
		} else {
			port, err := firewallrule.ParsePort(*rule.Port, *rule.Protocol)
			if err != nil {
				return nativeObject{}, errors.New("invalid native rich-rule port")
			}
			result.toHost = append(result.toHost, port)
		}
	}
	result.config = config
	return result, nil
}

func readManifest(path string) (map[string]nativeObject, error) {
	var manifest struct {
		SchemaVersion int               `json:"schemaVersion"`
		Objects       []json.RawMessage `json:"objects"`
	}
	if err := statefile.ReadDescriptor(path, &manifest); err != nil {
		return nil, err
	}
	if manifest.SchemaVersion != 2 || manifest.Objects == nil {
		return nil, errors.New("native firewalld projection manifest is invalid")
	}
	objects := make(map[string]nativeObject)
	for _, raw := range manifest.Objects {
		object, err := parseFirewallObject(raw)
		if err != nil {
			return nil, err
		}
		if _, present := objects[object.name]; present {
			return nil, errors.New("duplicate native firewall object")
		}
		objects[object.name] = object
	}
	for _, object := range objects {
		for _, zone := range []string{object.ingress, object.egress} {
			if strings.HasPrefix(zone, "nv2z") && objects[zone].kind != "zone" {
				return nil, fmt.Errorf("projected policy references missing zone %s: INVALID_ZONE", zone)
			}
		}
	}
	return objects, nil
}

type Host struct {
	Client, Offline string
	// config is firewalld's system configuration. The next version is staged
	// beside it, so both can be exchanged in one step.
	Config string
}

func (host Host) run(ctx context.Context, binary string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	output, err := exec.CommandContext(ctx, binary, args...).Output() // #nosec G204 -- binary pinned by Nix, fixed arguments
	if err == nil {
		return string(output), nil
	}
	detail := strings.TrimSpace(string(output))
	var exit *exec.ExitError
	if errors.As(err, &exit) && len(exit.Stderr) != 0 {
		detail = strings.TrimSpace(string(exit.Stderr))
	}
	return "", fmt.Errorf("%s %s: %w: %.4000s", filepath.Base(binary), strings.Join(args, " "), err, detail)
}

// ownedBlocks splits the output of --list-all-zones or --list-all-policies
// into the objects of V2. The order inside a set differs between two listings.
func ownedBlocks(listing string) map[string][]string {
	blocks := map[string][]string{}
	name := ""
	for line := range strings.Lines(listing) {
		words := strings.Fields(line)
		if len(words) == 0 {
			continue
		}
		if line[0] != ' ' && line[0] != '\t' {
			name = words[0]
			if nativerule.OwnsFirewallObject(name) {
				blocks[name] = []string{}
			}
			continue
		}
		if _, owned := blocks[name]; owned {
			slices.Sort(words)
			blocks[name] = append(blocks[name], strings.Join(words, " "))
		}
	}
	for _, lines := range blocks {
		slices.Sort(lines)
	}
	return blocks
}

// verify compares the running objects of V2 with those that firewalld read
// from its files.
func (host Host) verify(ctx context.Context, names []string) error {
	if _, err := host.run(ctx, host.Client, "--state"); err != nil {
		return err
	}
	running := map[string][]string{}
	for _, list := range []string{"--list-all-zones", "--list-all-policies"} {
		runtime, err := host.run(ctx, host.Client, list)
		if err != nil {
			return err
		}
		permanent, err := host.run(ctx, host.Client, "--permanent", list)
		if err != nil {
			return err
		}
		blocks, configured := ownedBlocks(runtime), ownedBlocks(permanent)
		for name, lines := range blocks {
			if !slices.Equal(lines, configured[name]) {
				return fmt.Errorf("firewalld runs %s differently from its configuration", name)
			}
		}
		maps.Copy(running, blocks)
	}
	for _, name := range names {
		if _, present := running[name]; !present {
			return fmt.Errorf("firewalld reload omitted projected objects: %s", name)
		}
		delete(running, name)
	}
	for name := range running {
		return fmt.Errorf("firewalld still runs the removed object %s", name)
	}
	return nil
}

func (host Host) activate(ctx context.Context, names []string) error {
	if _, err := host.run(ctx, host.Client, "--reload"); err != nil {
		return err
	}
	return host.verify(ctx, names)
}

// replace installs exactly the given objects of V2 and leaves every other file
// alone. firewalld reads either the old or the new configuration, also after a
// power cut.
func (host Host) replace(ctx context.Context, objects []nativeObject, names []string) (bool, error) {
	current, err := readFirewallTree(host.Config)
	if err != nil {
		return false, err
	}
	next, err := current.withObjects(objects)
	if err != nil {
		return false, err
	}
	// The staging directory of an interrupted run means that firewalld may not
	// have read the current configuration.
	staging := host.Config + ".next"
	_, interrupted := os.Lstat(staging)
	if maps.Equal(current, next) && errors.Is(interrupted, fs.ErrNotExist) && host.verify(ctx, names) == nil {
		return false, nil
	}
	if err := os.RemoveAll(staging); err != nil {
		return false, err
	}
	if err := next.write(staging); err != nil {
		return false, err
	}
	if _, err := host.run(ctx, host.Offline, "--system-config="+staging, "--check-config"); err != nil {
		return false, errors.Join(err, os.RemoveAll(staging))
	}
	if err := exchangeDirectories(staging, host.Config); err != nil {
		return false, err
	}
	// From here on a failure needs the previous configuration back.
	err = nascommon.FsyncDirectory(filepath.Dir(host.Config))
	var previous firewallTree
	if err == nil {
		// firewall-cmd --permanent takes no lock of ours, so a rule can arrive
		// between the read and the exchange.
		previous, err = readFirewallTree(staging)
	}
	if err == nil && !maps.Equal(previous, current) {
		err = errors.New("the firewalld configuration changed during the apply")
	}
	if err == nil {
		err = host.activate(ctx, names)
	}
	if err != nil {
		return false, errors.Join(err, host.restore(ctx, staging))
	}
	// The next run finds what remains, and activates the configuration again.
	return true, outcome.Committed("the firewall", os.RemoveAll(staging))
}

// restore also runs when the apply was cancelled, because firewalld must not
// keep a configuration that failed its check.
func (host Host) restore(ctx context.Context, previous string) error {
	ctx = context.WithoutCancel(ctx)
	err := exchangeDirectories(previous, host.Config)
	if err == nil {
		// The old files are in place, so firewalld must read them whether or not
		// they are on the disk yet.
		_, reloaded := host.run(ctx, host.Client, "--reload")
		err = errors.Join(nascommon.FsyncDirectory(filepath.Dir(host.Config)), reloaded)
	}
	if err != nil {
		return fmt.Errorf("the previous firewall is not restored: %w", err)
	}
	return os.RemoveAll(previous)
}

// admitFirewall refuses, before firewalld is touched, a manifest that would
// leave the appliance's management ports unreachable from the LAN or let an
// application redirect one of them. networks come from the configuration of the
// appliance and not from the manifest.
func admitFirewall(objects []nativeObject, lan string, networks map[string]firewallrule.Network) error {
	admins := 0
	zones := []string{lan}
	own := map[string]firewallrule.Network{}
	for name, network := range networks {
		if !SafeZone(network.Zone) || slices.Contains(zones, network.Zone) || !firewallrule.ValidNetwork(network, lan) {
			return fmt.Errorf("network %q has no ID or no zone of its own", name)
		}
		zones = append(zones, network.Zone)
		own[networkPolicyName(name)] = network
	}
	for _, object := range objects {
		if object.kind == "policy" && object.name == remoteAdminPolicy {
			if err := firewallrule.AdmitAdmin(object.policy, lan, object.ports, object.forwards, object.richRules); err != nil {
				return err
			}
			admins++
		}
	}
	if admins != 1 {
		return errors.New("firewalld manifest must contain exactly one management policy")
	}
	for _, object := range objects {
		if object.kind != "policy" || object.name == remoteAdminPolicy {
			continue
		}
		var err error
		if network, found := own[object.name]; found {
			err = firewallrule.AdmitNetwork(object.policy, network, object.ports, object.forwards, object.toHost, object.richRules)
		} else if object.name == signInPolicy {
			err = firewallrule.AdmitSignIn(object.policy, signInZone, object.ports, object.forwards, object.toHost)
		} else {
			err = firewallrule.AdmitOther(zones, object.policy, object.forwards, object.toHost)
		}
		if err != nil {
			return fmt.Errorf("%s: %w", object.name, err)
		}
	}
	return nil
}

func Reconcile(ctx context.Context, path, lan string, networks map[string]firewallrule.Network, host Host) (map[string]any, error) {
	objects, err := readManifest(path)
	if err != nil {
		return nil, err
	}
	names := slices.Sorted(maps.Keys(objects))
	ordered := make([]nativeObject, 0, len(objects))
	for _, name := range names {
		ordered = append(ordered, objects[name])
	}
	if err := admitFirewall(ordered, lan, networks); err != nil {
		return nil, err
	}
	changed, err := host.replace(ctx, ordered, names)
	result := map[string]any{"ok": true, "changed": changed, "objects": names, "runtimeVerified": true}
	if outcome.IsCommitted(err) {
		result["warning"] = err.Error()
	} else if err != nil {
		return nil, err
	}
	return result, nil
}
