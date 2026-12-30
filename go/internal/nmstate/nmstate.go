// Package nmstate derives the VLANs of the applications and applies them.
package nmstate

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/appmodel"
	"github.com/TheDirepack/Nix-nas/go/internal/inputrule"
	"github.com/TheDirepack/Nix-nas/go/internal/nativetool"
)

type State struct {
	SchemaVersion   int                            `json:"schemaVersion"`
	NetworkProfiles map[string]appmodel.VLANPolicy `json:"networkProfiles"`
	Services        map[string]struct {
		Enabled        *bool               `json:"enabled"`
		Managed        *bool               `json:"managed"`
		Network        appmodel.VLANPolicy `json:"network"`
		NetworkProfile string              `json:"networkProfile"`
	} `json:"services"`
}

type vlanLink struct {
	Parent string `json:"base-iface"`
	ID     int    `json:"id"`
}

type vrfLink struct {
	Ports []string `json:"port"`
	Table uint64   `json:"route-table-id"`
}

type link struct {
	Name  string         `json:"name"`
	State string         `json:"state,omitempty"`
	Type  string         `json:"type,omitempty"`
	VLAN  *vlanLink      `json:"vlan,omitempty"`
	VRF   *vrfLink       `json:"vrf,omitempty"`
	IPv4  map[string]any `json:"ipv4,omitempty"`
	IPv6  map[string]any `json:"ipv6,omitempty"`
}

type links struct {
	Interfaces []link `json:"interfaces"`
}

func compileVLANs(effective State, defaultParent string) (links, error) {
	if effective.SchemaVersion != 3 || effective.Services == nil {
		return links{}, errors.New("compiled effective state must be a schemaVersion 3 object with services")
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
				return links{}, errors.New("compiled network profile is missing")
			}
			policy = found
		}
		if policy.VLANID == nil && policy.VLANParent == "" {
			continue
		}
		if policy.VLANID == nil || *policy.VLANID < 1 || *policy.VLANID > 4094 {
			return links{}, errors.New("network vlanId must be an integer from 1 through 4094")
		}
		parent := policy.VLANParent
		if parent == "" {
			parent = defaultParent
		}
		if parent == "" {
			return links{}, errors.New("network.vlanId requires nas.networking.applicationVlanParent")
		}
		if !inputrule.Interface(parent) {
			return links{}, errors.New("network vlanParent is not a safe interface name")
		}
		id := *policy.VLANID
		key := appmodel.VLANKey(parent, id)
		number, err := strconv.ParseUint(key, 16, 64)
		if err != nil {
			return links{}, err
		}
		value := binding{id: id, parent: parent, table: 1000000000 + number%3000000000}
		if other, present := bindings[key]; present && other != value {
			return links{}, errors.New("network VLAN binding collision")
		}
		bindings[key] = value
	}
	result := links{Interfaces: make([]link, 0, 2*len(bindings))}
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
			return links{}, errors.New("network VLAN interface name collision")
		}
		names[vlanInterface], names[vrfInterface] = true, true
		result.Interfaces = append(result.Interfaces,
			link{
				Name: vlanInterface, Type: "vlan", State: "up",
				VLAN: &vlanLink{Parent: value.parent, ID: value.id},
				IPv4: map[string]any{"enabled": true, "dhcp": true, "auto-dns": false, "auto-routes": true, "auto-gateway": true},
				IPv6: map[string]any{"enabled": true, "dhcp": true, "autoconf": true, "auto-dns": false, "auto-routes": true, "auto-gateway": true},
			}, link{
				Name: vrfInterface, Type: "vrf", State: "up",
				VRF:  &vrfLink{Ports: []string{vlanInterface}, Table: value.table},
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
func (state links) check(reported links) error {
	current := map[string]link{}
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

func (entry link) sameLink(other link) bool {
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
func (state links) owned() links {
	result := links{Interfaces: []link{}}
	for _, entry := range state.Interfaces {
		if !ownedVLAN(entry.Name) {
			continue
		}
		if entry.VRF != nil {
			ports := slices.DeleteFunc(slices.Clone(entry.VRF.Ports), func(port string) bool { return !ownedVLAN(port) })
			entry.VRF = &vrfLink{Ports: ports, Table: entry.VRF.Table}
		}
		result.Interfaces = append(result.Interfaces, entry)
	}
	return result
}

// removed names the interfaces of V2 that are in the other state only. A VRF
// comes before the VLAN that is its port.
func (state links) removed(other links) []string {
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

func command(parent context.Context, seconds int, executable string, input io.Reader, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(parent, time.Duration(seconds)*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, executable, []string(args)...) // #nosec G204 -- pinned nmstatectl with fixed arguments
	cmd.Stdin = input
	result, diagnostic, err := nativetool.Capture(cmd, 16<<20)
	if err != nil {
		detail := strings.TrimSpace(diagnostic)
		if detail == "" {
			detail = strings.TrimSpace(string(result))
		}
		return nil, fmt.Errorf("nmstatectl %s: %w: %.4000s", args[0], err, detail)
	}
	return result, nil
}

type nmstatectl struct{ binary string }

func (host nmstatectl) show(ctx context.Context) (links, error) {
	reported, err := command(ctx, 30, host.binary, nil, "show", "--json")
	if err != nil {
		return links{}, err
	}
	var current links
	if err := json.Unmarshal(reported, &current); err != nil || current.Interfaces == nil {
		return links{}, errors.New("nmstatectl show returned an invalid interface list")
	}
	return current, nil
}

// apply moves the interfaces of V2 from one state to another and reads the
// result back.
func (host nmstatectl) apply(ctx context.Context, from, to links) error {
	request := links{Interfaces: slices.Clone(to.Interfaces)}
	for _, name := range to.removed(from) {
		request.Interfaces = append(request.Interfaces, link{Name: name, State: "absent"})
	}
	if len(request.Interfaces) == 0 {
		return nil
	}
	data, err := json.Marshal(request)
	if err != nil {
		return err
	}
	if _, err := command(ctx, 90, host.binary, bytes.NewReader(data), "apply", "-"); err != nil {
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
func (host nmstatectl) restore(ctx context.Context, previous links) error {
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

func Reconcile(ctx context.Context, effective State, parent, executable string) (map[string]any, error) {
	desired, err := compileVLANs(effective, parent)
	if err != nil {
		return nil, err
	}
	host := nmstatectl{executable}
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
