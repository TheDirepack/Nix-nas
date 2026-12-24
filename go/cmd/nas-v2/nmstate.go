package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/inputrule"
	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
)

type vlanPolicy struct {
	VLANID     *int   `json:"vlanId"`
	VLANParent string `json:"vlanParent"`
}

type vlanEffective struct {
	SchemaVersion   int                   `json:"schemaVersion"`
	NetworkProfiles map[string]vlanPolicy `json:"networkProfiles"`
	Services        map[string]struct {
		Enabled        *bool      `json:"enabled"`
		Managed        *bool      `json:"managed"`
		Network        vlanPolicy `json:"network"`
		NetworkProfile string     `json:"networkProfile"`
	} `json:"services"`
}

type nmstateVLAN struct {
	Parent string `json:"base-iface"`
	ID     int    `json:"id"`
}

type nmstateVRF struct {
	Ports []string `json:"port"`
	Table uint64   `json:"route-table-id"`
}

type nmstateInterface struct {
	Name  string         `json:"name"`
	State string         `json:"state,omitempty"`
	Type  string         `json:"type,omitempty"`
	VLAN  *nmstateVLAN   `json:"vlan,omitempty"`
	VRF   *nmstateVRF    `json:"vrf,omitempty"`
	IPv4  map[string]any `json:"ipv4,omitempty"`
	IPv6  map[string]any `json:"ipv6,omitempty"`
}

type nmstateInterfaces struct {
	Interfaces []nmstateInterface `json:"interfaces"`
}

func vlanKey(parent string, id int) string {
	hash := sha256.Sum256([]byte(parent + "\x00" + strconv.Itoa(id)))
	return hex.EncodeToString(hash[:5])
}

func compileVLANs(effective vlanEffective, defaultParent string) (nmstateInterfaces, error) {
	if effective.SchemaVersion != 3 || effective.Services == nil {
		return nmstateInterfaces{}, errors.New("compiled effective state must be a schemaVersion 3 object with services")
	}
	type binding struct {
		id     int
		parent string
		table  uint64
	}
	bindings := make(map[string]binding)
	var serviceIDs []string
	for id := range effective.Services {
		serviceIDs = append(serviceIDs, id)
	}
	slices.Sort(serviceIDs)
	for _, key := range serviceIDs {
		service := effective.Services[key]
		if (service.Enabled != nil && !*service.Enabled) || (service.Managed != nil && !*service.Managed) {
			continue
		}
		policy := service.Network
		if service.NetworkProfile != "" {
			found, ok := effective.NetworkProfiles[service.NetworkProfile]
			if !ok {
				return nmstateInterfaces{}, errors.New("compiled network profile is missing")
			}
			policy = found
		}
		if policy.VLANID == nil && policy.VLANParent == "" {
			continue
		}
		if policy.VLANID == nil || *policy.VLANID < 1 || *policy.VLANID > 4094 {
			return nmstateInterfaces{}, errors.New("network vlanId must be an integer from 1 through 4094")
		}
		parent := policy.VLANParent
		if parent == "" {
			parent = defaultParent
		}
		if parent == "" {
			return nmstateInterfaces{}, errors.New("network.vlanId requires nas.networking.applicationVlanParent")
		}
		if !inputrule.Interface(parent) {
			return nmstateInterfaces{}, errors.New("network vlanParent is not a safe interface name")
		}
		id := *policy.VLANID
		key := vlanKey(parent, id)
		number, err := strconv.ParseUint(key, 16, 64)
		if err != nil {
			return nmstateInterfaces{}, err
		}
		value := binding{id: id, parent: parent, table: 1000000000 + number%3000000000}
		if other, present := bindings[key]; present && other != value {
			return nmstateInterfaces{}, errors.New("network VLAN binding collision")
		}
		bindings[key] = value
	}
	result := nmstateInterfaces{Interfaces: make([]nmstateInterface, 0, 2*len(bindings))}
	names := make(map[string]bool)
	var bindingIDs []string
	for id := range bindings {
		bindingIDs = append(bindingIDs, id)
	}
	slices.Sort(bindingIDs)
	for _, key := range bindingIDs {
		value := bindings[key]
		vlanInterface, vrfInterface := "nv2vl"+key[:8], "nv2vrf"+key[:7]
		if names[vlanInterface] || names[vrfInterface] {
			return nmstateInterfaces{}, errors.New("network VLAN interface name collision")
		}
		names[vlanInterface], names[vrfInterface] = true, true
		result.Interfaces = append(result.Interfaces,
			nmstateInterface{
				Name: vlanInterface, Type: "vlan", State: "up",
				VLAN: &nmstateVLAN{Parent: value.parent, ID: value.id},
				IPv4: map[string]any{"enabled": true, "dhcp": true, "auto-dns": false, "auto-routes": true, "auto-gateway": true},
				IPv6: map[string]any{"enabled": true, "dhcp": true, "autoconf": true, "auto-dns": false, "auto-routes": true, "auto-gateway": true},
			}, nmstateInterface{
				Name: vrfInterface, Type: "vrf", State: "up",
				VRF:  &nmstateVRF{Ports: []string{vlanInterface}, Table: value.table},
				IPv4: map[string]any{"enabled": false},
				IPv6: map[string]any{"enabled": false},
			})
	}
	return result, nil
}

func ownedVLAN(name string) bool {
	return inputrule.HexTail(name, "nv2vrf", 7) || inputrule.HexTail(name, "nv2vl", 8)
}

// check compares the interfaces of V2 with a state that nmstate reported.
func (state nmstateInterfaces) check(reported nmstateInterfaces) error {
	current := map[string]nmstateInterface{}
	for _, entry := range reported.Interfaces {
		if ownedVLAN(entry.Name) {
			current[entry.Name] = entry
		}
	}
	for _, wanted := range state.Interfaces {
		entry, present := current[wanted.Name]
		delete(current, wanted.Name)
		if !present || !wanted.sameLink(entry) {
			return fmt.Errorf("interface %s is not in the requested state", wanted.Name)
		}
	}
	for name := range current {
		return fmt.Errorf("interface %s is still present", name)
	}
	return nil
}

func (entry nmstateInterface) sameLink(other nmstateInterface) bool {
	if entry.Type != other.Type || entry.State != other.State ||
		(entry.VLAN == nil) != (other.VLAN == nil) || (entry.VRF == nil) != (other.VRF == nil) {
		return false
	}
	if entry.VLAN != nil && *entry.VLAN != *other.VLAN {
		return false
	}
	if entry.VRF == nil {
		return true
	}
	// The bridges of running containers are ports as well.
	return entry.VRF.Table == other.VRF.Table && !slices.ContainsFunc(entry.VRF.Ports, func(port string) bool {
		return !slices.Contains(other.VRF.Ports, port)
	})
}

// owned returns the interfaces of V2, without the ports that Podman attached.
func (state nmstateInterfaces) owned() nmstateInterfaces {
	result := nmstateInterfaces{Interfaces: []nmstateInterface{}}
	for _, entry := range state.Interfaces {
		if !ownedVLAN(entry.Name) {
			continue
		}
		if entry.VRF != nil {
			ports := slices.DeleteFunc(slices.Clone(entry.VRF.Ports), func(port string) bool { return !ownedVLAN(port) })
			entry.VRF = &nmstateVRF{Ports: ports, Table: entry.VRF.Table}
		}
		result.Interfaces = append(result.Interfaces, entry)
	}
	return result
}

// removed names the interfaces of V2 that are in the other state only. A VRF
// comes before the VLAN that is its port.
func (state nmstateInterfaces) removed(other nmstateInterfaces) []string {
	names := map[string]bool{}
	for _, entry := range other.Interfaces {
		names[entry.Name] = ownedVLAN(entry.Name)
	}
	for _, entry := range state.Interfaces {
		names[entry.Name] = false
	}
	maps.DeleteFunc(names, func(_ string, stale bool) bool { return !stale })
	sorted := slices.AppendSeq([]string{}, maps.Keys(names))
	slices.SortFunc(sorted, func(a, b string) int { return cmp.Compare(b, a) })
	return sorted
}

func nmstateCommand(parent context.Context, seconds int, executable string, input io.Reader, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(parent, time.Duration(seconds)*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, executable, []string(args)...) // #nosec G204 -- pinned nmstatectl with fixed arguments
	cmd.Stdin = input
	result, err := cmd.Output()
	if err != nil {
		detail := strings.TrimSpace(string(result))
		var exit *exec.ExitError
		if errors.As(err, &exit) && len(exit.Stderr) != 0 {
			detail = strings.TrimSpace(string(exit.Stderr))
		}
		return nil, fmt.Errorf("nmstatectl %s: %w: %.4000s", args[0], err, detail)
	}
	return result, nil
}

type nmstateHost struct{ binary string }

func (host nmstateHost) show(ctx context.Context) (nmstateInterfaces, error) {
	reported, err := nmstateCommand(ctx, 30, host.binary, nil, "show", "--json")
	if err != nil {
		return nmstateInterfaces{}, err
	}
	var current nmstateInterfaces
	if err := json.Unmarshal(reported, &current); err != nil || current.Interfaces == nil {
		return nmstateInterfaces{}, errors.New("nmstatectl show returned an invalid interface list")
	}
	return current, nil
}

// apply moves the interfaces of V2 from one state to another and reads the
// result back.
func (host nmstateHost) apply(ctx context.Context, from, to nmstateInterfaces) error {
	request := nmstateInterfaces{Interfaces: slices.Clone(to.Interfaces)}
	for _, name := range to.removed(from) {
		request.Interfaces = append(request.Interfaces, nmstateInterface{Name: name, State: "absent"})
	}
	if len(request.Interfaces) == 0 {
		return nil
	}
	data, err := json.Marshal(request)
	if err != nil {
		return err
	}
	if _, err := nmstateCommand(ctx, 90, host.binary, bytes.NewReader(data), "apply", "-"); err != nil {
		return err
	}
	current, err := host.show(ctx)
	if err != nil {
		return err
	}
	return to.check(current)
}

// restore brings the interfaces of V2 back after a failed apply. nmstate undoes
// an apply that it rejects itself, which leaves nothing to do.
func (host nmstateHost) restore(ctx context.Context, previous nmstateInterfaces) error {
	ctx = context.WithoutCancel(ctx)
	current, err := host.show(ctx)
	if err == nil && previous.check(current) != nil {
		err = host.apply(ctx, current, previous)
	}
	if err != nil {
		return fmt.Errorf("the previous application VLANs are not restored: %w", err)
	}
	return nil
}

func reconcileVLANs(ctx context.Context, effective vlanEffective, parent, executable string) (map[string]any, error) {
	desired, err := compileVLANs(effective, parent)
	if err != nil {
		return nil, err
	}
	host := nmstateHost{executable}
	current, err := host.show(ctx)
	if err != nil {
		return nil, err
	}
	if err := host.apply(ctx, current, desired); err != nil {
		return nil, errors.Join(err, host.restore(ctx, current.owned()))
	}
	names := make([]string, 0, len(desired.Interfaces))
	for _, entry := range desired.Interfaces {
		names = append(names, entry.Name)
	}
	slices.Sort(names)
	return map[string]any{"ok": true, "desiredInterfaces": names, "removedInterfaces": desired.removed(current)}, nil
}

func runNMState(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("nas-v2 nmstate-reconcile", flag.ContinueOnError)
	flags.SetOutput(stderr)
	path := flags.String("effective", "", "path to the compiled effective state")
	binary := flags.String("nmstatectl", "nmstatectl", "nmstatectl executable")
	parent := flags.String("vlan-parent", "", "host VLAN interface")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *path == "" || *binary == "" || flags.NArg() != 0 {
		fmt.Fprintln(stderr, "usage: nas-v2 nmstate-reconcile --effective FILE [--nmstatectl FILE] [--vlan-parent NAME]")
		return 2
	}
	var effective vlanEffective
	err := statefile.ReadDescriptor(*path, &effective)
	if err == nil {
		var result map[string]any
		result, err = reconcileVLANs(ctx, effective, *parent, *binary)
		if err == nil {
			err = json.NewEncoder(stdout).Encode(result)
		}
	}
	if err != nil {
		fmt.Fprintf(stderr, "nas-v2 nmstate-reconcile: %v\n", err)
		return 1
	}
	return 0
}
