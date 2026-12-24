package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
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
	"github.com/TheDirepack/Nix-nas/go/internal/nativerule"
	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
)

type firewallObject struct {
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

func parseFirewallObject(raw json.RawMessage) (firewallObject, error) {
	var header struct {
		Kind, Name string
	}
	if err := json.Unmarshal(raw, &header); err != nil {
		return firewallObject{}, err
	}
	if !nativerule.OwnsFirewallObject(header.Name) {
		return firewallObject{}, errors.New("outside the V2 ownership namespace")
	}
	result := firewallObject{kind: header.Kind, name: header.Name}
	switch header.Kind {
	case "zone":
		var zone struct{ Kind, Name, Interface string }
		if err := strictFirewallObject(raw, &zone); err != nil {
			return firewallObject{}, err
		}
		if header.Name[3] != 'z' || (!inputrule.HexTail(zone.Interface, "nv2", 11) &&
			(header.Name != defaultNetworkZone || zone.Interface != defaultNetworkBridge)) {
			return firewallObject{}, errors.New("invalid projected native zone")
		}
		result.config = firewallZoneXML{Interface: firewallNameXML{zone.Interface}}
		return result, nil
	case "policy":
		if header.Name[3] == 'z' {
			return firewallObject{}, errors.New("invalid projected native policy")
		}
		return parseFirewallPolicy(raw, result)
	default:
		return firewallObject{}, errors.New("invalid native firewall object kind")
	}
}

func parseFirewallPolicy(raw json.RawMessage, result firewallObject) (firewallObject, error) {
	var policy struct {
		Kind, Name, Target, Ingress, Egress string
		Priority                            int
		Ports, ForwardPorts                 [][]string
		RichRules                           []json.RawMessage
	}
	if err := strictFirewallObject(raw, &policy); err != nil {
		return firewallObject{}, err
	}
	if policy.Priority == 0 || policy.Priority < -32767 || policy.Priority > 32767 ||
		(policy.Target != "ACCEPT" && policy.Target != "DROP" && policy.Target != "CONTINUE") {
		return firewallObject{}, errors.New("invalid policy target or priority")
	}
	if !firewallZone(policy.Ingress) || !firewallZone(policy.Egress) {
		return firewallObject{}, errors.New("unsafe projected policy zone")
	}
	if policy.Ports == nil || policy.ForwardPorts == nil || policy.RichRules == nil {
		return firewallObject{}, errors.New("invalid native policy collections")
	}
	result.ingress, result.egress = policy.Ingress, policy.Egress
	result.policy = firewallrule.Policy{Name: policy.Name, Target: policy.Target, Ingress: policy.Ingress, Egress: policy.Egress, Priority: policy.Priority}
	config := firewallPolicyXML{
		Target: policy.Target, Priority: policy.Priority,
		Ingress: firewallNameXML{policy.Ingress}, Egress: firewallNameXML{policy.Egress},
	}
	for _, item := range policy.Ports {
		if len(item) != 2 {
			return firewallObject{}, errors.New("invalid native policy port")
		}
		port, err := firewallrule.ParsePort(item[0], item[1])
		if err != nil {
			return firewallObject{}, errors.New("invalid native policy port")
		}
		result.ports = append(result.ports, port)
		result.toHost = append(result.toHost, port)
	}
	config.Ports = joinedPorts(result.ports)
	for _, item := range policy.ForwardPorts {
		if len(item) != 3 || !validPort(item[2], item[1]) {
			return firewallObject{}, errors.New("invalid native forward port")
		}
		port, err := firewallrule.ParsePort(item[0], item[1])
		if err != nil {
			return firewallObject{}, errors.New("invalid native forward port")
		}
		target, err := firewallrule.ParsePort(item[2], item[1])
		if err != nil {
			return firewallObject{}, errors.New("invalid native forward port")
		}
		result.forwards = append(result.forwards, port)
		result.toHost = append(result.toHost, target)
		config.Forwards = append(config.Forwards, firewallPortXML{Port: item[0], Protocol: item[1], ToPort: item[2]})
	}
	for _, rawRule := range policy.RichRules {
		var rule richFirewallRule
		if err := strictFirewallObject(rawRule, &rule); err != nil {
			return firewallObject{}, err
		}
		ruleConfig, err := rule.config()
		if err != nil {
			return firewallObject{}, err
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
				return firewallObject{}, errors.New("invalid native rich-rule port")
			}
			result.toHost = append(result.toHost, port)
		}
	}
	result.config = config
	return result, nil
}

func readFirewallManifest(path string) (map[string]firewallObject, error) {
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
	objects := make(map[string]firewallObject)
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

type firewalldHost struct {
	client, offline string
	// config is firewalld's system configuration. The next version is staged
	// beside it, so both can be exchanged in one step.
	config string
}

func (host firewalldHost) run(ctx context.Context, binary string, args ...string) (string, error) {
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
func (host firewalldHost) verify(ctx context.Context, names []string) error {
	if _, err := host.run(ctx, host.client, "--state"); err != nil {
		return err
	}
	running := map[string][]string{}
	for _, list := range []string{"--list-all-zones", "--list-all-policies"} {
		runtime, err := host.run(ctx, host.client, list)
		if err != nil {
			return err
		}
		permanent, err := host.run(ctx, host.client, "--permanent", list)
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

func (host firewalldHost) activate(ctx context.Context, names []string) error {
	if _, err := host.run(ctx, host.client, "--reload"); err != nil {
		return err
	}
	return host.verify(ctx, names)
}

// replace installs exactly the given objects of V2 and leaves every other file
// alone. firewalld reads either the old or the new configuration, also after a
// power cut.
func (host firewalldHost) replace(ctx context.Context, objects []firewallObject, names []string) (bool, error) {
	current, err := readFirewallTree(host.config)
	if err != nil {
		return false, err
	}
	next, err := current.withObjects(objects)
	if err != nil {
		return false, err
	}
	// The staging directory of an interrupted run means that firewalld may not
	// have read the current configuration.
	staging := host.config + ".next"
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
	if _, err := host.run(ctx, host.offline, "--system-config="+staging, "--check-config"); err != nil {
		return false, errors.Join(err, os.RemoveAll(staging))
	}
	if err := exchangeDirectories(staging, host.config); err != nil {
		return false, err
	}
	// firewall-cmd --permanent takes no lock of ours, so a rule can arrive
	// between the read and the exchange.
	previous, err := readFirewallTree(staging)
	if err == nil && !maps.Equal(previous, current) {
		err = errors.New("the firewalld configuration changed during the apply")
	}
	if err == nil {
		err = host.activate(ctx, names)
	}
	if err != nil {
		return false, errors.Join(err, host.restore(ctx, staging))
	}
	return true, os.RemoveAll(staging)
}

// restore also runs when the apply was cancelled, because firewalld must not
// keep a configuration that failed its check.
func (host firewalldHost) restore(ctx context.Context, previous string) error {
	ctx = context.WithoutCancel(ctx)
	err := exchangeDirectories(previous, host.config)
	if err == nil {
		_, err = host.run(ctx, host.client, "--reload")
	}
	if err != nil {
		return fmt.Errorf("the previous firewall is not restored: %w", err)
	}
	return os.RemoveAll(previous)
}

// admitFirewall refuses, before firewalld is touched, a manifest that would
// leave the appliance's management ports unreachable from the LAN or let an
// application redirect one of them.
func admitFirewall(objects []firewallObject, lan string) error {
	admins := 0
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
		if object.kind == "policy" && object.name != remoteAdminPolicy {
			if err := firewallrule.AdmitOther(lan, object.policy, object.forwards, object.toHost); err != nil {
				return fmt.Errorf("%s: %w", object.name, err)
			}
		}
	}
	return nil
}

func reconcileFirewall(ctx context.Context, path, lan string, host firewalldHost) (map[string]any, error) {
	objects, err := readFirewallManifest(path)
	if err != nil {
		return nil, err
	}
	names := slices.Sorted(maps.Keys(objects))
	ordered := make([]firewallObject, 0, len(objects))
	for _, name := range names {
		ordered = append(ordered, objects[name])
	}
	if err := admitFirewall(ordered, lan); err != nil {
		return nil, err
	}
	changed, err := host.replace(ctx, ordered, names)
	if err != nil {
		return nil, err
	}
	return map[string]any{"ok": true, "changed": changed, "objects": names, "runtimeVerified": true}, nil
}

func runFirewall(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("nas-v2 firewalld-reconcile", flag.ContinueOnError)
	flags.SetOutput(stderr)
	path := flags.String("manifest", "", "path to the generated firewalld manifest")
	var host firewalldHost
	flags.StringVar(&host.client, "firewall-cmd", "firewall-cmd", "firewall-cmd executable")
	flags.StringVar(&host.offline, "firewall-offline-cmd", "firewall-offline-cmd", "firewall-offline-cmd executable")
	flags.StringVar(&host.config, "config-root", "", "firewalld's system configuration directory")
	lan := flags.String("lan-zone", "", "firewalld zone of the trusted LAN that the management policy admits")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	host.config = filepath.Clean(host.config)
	if *path == "" || host.client == "" || host.offline == "" || !filepath.IsAbs(host.config) || *lan == "" || flags.NArg() != 0 {
		fmt.Fprintln(stderr, "usage: nas-v2 firewalld-reconcile --manifest FILE --lan-zone ZONE --config-root DIRECTORY [--firewall-cmd FILE] [--firewall-offline-cmd FILE]")
		return 2
	}
	result, err := reconcileFirewall(ctx, *path, *lan, host)
	if err == nil {
		err = json.NewEncoder(stdout).Encode(result)
	}
	if err != nil {
		fmt.Fprintf(stderr, "nas-v2 firewalld-reconcile: %v\n", err)
		return 1
	}
	return 0
}
