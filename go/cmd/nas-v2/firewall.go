package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/firewallrule"
	"github.com/TheDirepack/Nix-nas/go/internal/v2request"
)

var firewallInterface = regexp.MustCompile(`^nv2[0-9a-f]{11}$`)
var firewallZoneName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_-]{0,16}$`)

type firewallObject struct {
	kind, name      string
	priority        int
	ingress, egress string
	commands        [][]string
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
	Family      string  `json:"family"`
	Destination string  `json:"destination"`
	Port        *string `json:"port"`
	Protocol    *string `json:"protocol"`
}

func (rule richFirewallRule) argument() (string, error) {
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
		return "", errors.New("invalid native rich-rule destination or family")
	}
	command := fmt.Sprintf(`rule family="%s" priority="-10" destination address="%s"`, family, rule.Destination)
	if (rule.Port == nil) != (rule.Protocol == nil) {
		return "", errors.New("invalid native rich-rule port")
	}
	if rule.Port != nil {
		if !validPort(*rule.Port, *rule.Protocol) {
			return "", errors.New("invalid native rich-rule port")
		}
		command += fmt.Sprintf(` port port="%s" protocol="%s"`, *rule.Port, *rule.Protocol)
	}
	return command + " accept", nil
}

func strictFirewallObject(raw json.RawMessage, value any) error {
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.DisallowUnknownFields()
	return decoder.Decode(value)
}

func parseFirewallObject(raw json.RawMessage) (firewallObject, error) {
	var header /*@@@*/ struct {
		Kind, Name string
	}
	if err := json.Unmarshal(raw, &header); err != nil {
		return firewallObject{}, err
	}
	if !v2request.OwnsFirewallObject(header.Name) {
		return firewallObject{}, errors.New("outside the V2 ownership namespace")
	}
	result := firewallObject{kind: header.Kind, name: header.Name}
	switch header.Kind {
	case "zone":
		var zone /*@@@*/ struct{ Kind, Name, Interface string }
		if err := strictFirewallObject(raw, &zone); err != nil {
			return firewallObject{}, err
		}
		if header.Name[3] != 'z' || !firewallInterface.MatchString(zone.Interface) {
			return firewallObject{}, errors.New("invalid projected native zone")
		}
		result.commands = [][]string{
			{"--new-zone=" + zone.Name},
			{"--zone=" + zone.Name, "--add-interface=" + zone.Interface},
		}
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
	var policy /*@@@*/ struct {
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
	if !firewallZoneName.MatchString(policy.Ingress) || !firewallZoneName.MatchString(policy.Egress) {
		return firewallObject{}, errors.New("unsafe projected policy zone")
	}
	if policy.Ports == nil || policy.ForwardPorts == nil || policy.RichRules == nil {
		return firewallObject{}, errors.New("invalid native policy collections")
	}
	result.priority, result.ingress, result.egress = policy.Priority, policy.Ingress, policy.Egress
	result.policy = firewallrule.Policy{Name: policy.Name, Target: policy.Target, Ingress: policy.Ingress, Egress: policy.Egress, Priority: policy.Priority}
	prefix := "--policy=" + policy.Name
	result.commands = [][]string{
		{"--new-policy=" + policy.Name},
		{prefix, "--set-target=" + policy.Target},
		{prefix, "--set-priority=" + strconv.Itoa(policy.Priority)},
		{prefix, "--add-ingress-zone=" + policy.Ingress},
		{prefix, "--add-egress-zone=" + policy.Egress},
	}
	for _, item := range policy.Ports {
		if len(item) != 2 {
			return firewallObject{}, errors.New("invalid native policy port")
		}
		port, err := firewallrule.ParsePort(item[0], item[1])
		if err != nil {
			return firewallObject{}, errors.New("invalid native policy port")
		}
		result.ports = append( /*@ perm(1/2), @*/ result.ports, port)
		result.toHost = append( /*@ perm(1/2), @*/ result.toHost, port)
		result.commands = append( /*@ perm(1/2), @*/ result.commands, []string{prefix, "--add-port=" + item[0] + "/" + item[1]})
	}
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
		result.forwards = append( /*@ perm(1/2), @*/ result.forwards, port)
		result.toHost = append( /*@ perm(1/2), @*/ result.toHost, target)
		argument := fmt.Sprintf("--add-forward-port=port=%s:proto=%s:toport=%s", item[0], item[1], item[2])
		result.commands = append( /*@ perm(1/2), @*/ result.commands, []string{prefix, argument})
	}
	for _, rawRule := range policy.RichRules {
		var rule /*@@@*/ richFirewallRule
		if err := strictFirewallObject(rawRule, &rule); err != nil {
			return firewallObject{}, err
		}
		argument, err := rule.argument()
		if err != nil {
			return firewallObject{}, err
		}
		result.commands = append( /*@ perm(1/2), @*/ result.commands, []string{prefix, "--add-rich-rule=" + argument})
		result.richRules++
		if rule.Port == nil {
			result.toHost = append( /*@ perm(1/2), @*/ result.toHost, firewallrule.Port{First: 1, Last: 65535, Protocol: "tcp"}, firewallrule.Port{First: 1, Last: 65535, Protocol: "udp"})
		} else {
			port, err := firewallrule.ParsePort(*rule.Port, *rule.Protocol)
			if err != nil {
				return firewallObject{}, errors.New("invalid native rich-rule port")
			}
			result.toHost = append( /*@ perm(1/2), @*/ result.toHost, port)
		}
	}
	return result, nil
}

func readFirewallManifest(path string) (map[string]firewallObject, error) {
	var manifest /*@@@*/ struct {
		SchemaVersion int               `json:"schemaVersion"`
		Objects       []json.RawMessage `json:"objects"`
	}
	if err := readDescriptor(path, &manifest); err != nil {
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

type firewallCLI struct {
	ctx  context.Context
	path string
}

func (cli firewallCLI) command(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(cli.ctx, time.Minute)
	defer cancel()                                                                /*@ as context.CancelSpec @*/
	output, err := exec.CommandContext(ctx, cli.path, []string(args)...).Output() // #nosec G204 -- binary pinned by Nix, object arguments validated
	if err == nil {
		return string(output), nil
	}
	detail := strings.TrimSpace(string(output))
	var exit /*@@@*/ *exec.ExitError
	if errors.As(err, &exit) && len(exit.Stderr) != 0 {
		detail = strings.TrimSpace(string(exit.Stderr))
	}
	return "", fmt.Errorf("firewall-cmd %s: %w: %.4000s", strings.Join(args, " "), err, detail)
}

func (cli firewallCLI) permanent(args ...string) (string, error) {
	return cli.command(append( /*@ perm(1/2), @*/ []string{"--permanent"}, []string(args)...)...)
}

func (cli firewallCLI) clearOwnedObjects() (bool, error) {
	zones, err := cli.permanent("--get-zones")
	if err != nil {
		return false, err
	}
	policies, err := cli.permanent("--get-policies")
	if err != nil {
		return false, err
	}
	var changed bool
	for _, group := range []struct{ kind, names string }{{"policy", policies}, {"zone", zones}} {
		names := strings.Fields(group.names)
		slices.Sort(names)
		for _, name := range slices.Compact(names) {
			if !v2request.OwnsFirewallObject(name) || (name[3] == 'z') != (group.kind == "zone") {
				continue
			}
			if _, err := cli.permanent("--delete-" + group.kind + "=" + name); err != nil {
				return false, err
			}
			changed = true
		}
	}
	return changed, nil
}

func (cli firewallCLI) verify(objects []firewallObject) error {
	if _, err := cli.command("--state"); err != nil {
		return err
	}
	zones, err := cli.command("--get-zones")
	if err != nil {
		return err
	}
	policies, err := cli.command("--get-policies")
	if err != nil {
		return err
	}
	zoneNames, policyNames := strings.Fields(zones), strings.Fields(policies)
	for _, object := range objects {
		names := policyNames
		if object.kind == "zone" {
			names = zoneNames
		}
		if !slices.Contains(names, object.name) {
			return fmt.Errorf("firewalld reload omitted projected objects: %s", object.name)
		}
	}
	return nil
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

func reconcileFirewall(ctx context.Context, path, executable, lan string) (map[string]any, error) {
	objects, err := readFirewallManifest(path)
	if err != nil {
		return nil, err
	}
	ordered := make([]firewallObject, 0, len(objects))
	names := make([]string, 0, len(objects))
	for name, object := range objects {
		ordered = append( /*@ perm(1/2), @*/ ordered, object)
		names = append( /*@ perm(1/2), @*/ names, name)
	}
	slices.Sort(names)
	slices.SortFunc(ordered, func(a, b firewallObject) int {
		if a.kind != b.kind {
			return cmp.Compare(b.kind, a.kind)
		}
		if priority := compareInt(a.priority, b.priority); priority != 0 {
			return priority
		}
		return cmp.Compare(a.name, b.name)
	})
	if err := admitFirewall(ordered, lan); err != nil {
		return nil, err
	}
	cli := firewallCLI{ctx: ctx, path: executable}
	deleted, err := cli.clearOwnedObjects()
	if err != nil {
		return nil, err
	}
	for _, object := range ordered {
		for _, command := range object.commands {
			if _, err := cli.permanent(command...); err != nil {
				return nil, err
			}
		}
	}
	for _, args := range []string{"--check-config", "--reload"} {
		if _, err := cli.command(args); err != nil {
			return nil, err
		}
	}
	if err := cli.verify(ordered); err != nil {
		return nil, err
	}
	return map[string]any{
		"ok": true, "changed": deleted || len(ordered) != 0,
		"objects":         names,
		"runtimeVerified": true, "nativePermanentApi": true,
	}, nil
}

func runFirewall(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("nas-v2 firewalld-reconcile", flag.ContinueOnError)
	flags.SetOutput(stderr)
	path := flags.String("manifest", "", "path to the generated firewalld manifest")
	binary := flags.String("firewall-cmd", "firewall-cmd", "firewall-cmd executable")
	lan := flags.String("lan-zone", "", "firewalld zone of the trusted LAN that the management policy admits")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *path == "" || *binary == "" || *lan == "" || flags.NArg() != 0 {
		fmt.Fprintln(stderr, "usage: nas-v2 firewalld-reconcile --manifest FILE --lan-zone ZONE [--firewall-cmd FILE]")
		return 2
	}
	result, err := reconcileFirewall(ctx, *path, *binary, *lan)
	if err == nil {
		err = json.NewEncoder(stdout).Encode(result)
	}
	if err != nil {
		fmt.Fprintf(stderr, "nas-v2 firewalld-reconcile: %v\n", err)
		return 1
	}
	return 0
}
