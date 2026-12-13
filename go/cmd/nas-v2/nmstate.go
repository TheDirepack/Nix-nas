package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

var vlanParentName = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,15}$`)
var v2VRFName = regexp.MustCompile(`^nv2vrf[0-9a-f]{7}$`)
var v2VLANName = regexp.MustCompile(`^nv2vl[0-9a-f]{8}$`)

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

type nmstateInterface struct {
	Name  string         `json:"name"`
	State string         `json:"state,omitempty"`
	Type  string         `json:"type,omitempty"`
	VLAN  map[string]any `json:"vlan,omitempty"`
	VRF   map[string]any `json:"vrf,omitempty"`
	IPv4  map[string]any `json:"ipv4,omitempty"`
	IPv6  map[string]any `json:"ipv6,omitempty"`
}

type nmstateInterfaces struct {
	Interfaces []nmstateInterface `json:"interfaces"`
}

func vlanKey(parent string, id int) string {
	hash /*@@@*/ := sha256.Sum256([]byte(parent + "\x00" + strconv.Itoa(id)))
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
		serviceIDs = append( /*@ perm(1/2), @*/ serviceIDs, id)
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
		if !vlanParentName.MatchString(parent) {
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
		bindingIDs = append( /*@ perm(1/2), @*/ bindingIDs, id)
	}
	slices.Sort(bindingIDs)
	for _, key := range bindingIDs {
		value := bindings[key]
		vlanInterface, vrfInterface := "nv2vl"+key[:8], "nv2vrf"+key[:7]
		if names[vlanInterface] || names[vrfInterface] {
			return nmstateInterfaces{}, errors.New("network VLAN interface name collision")
		}
		names[vlanInterface], names[vrfInterface] = true, true
		result.Interfaces = append( /*@ perm(1/2), @*/ result.Interfaces,
			nmstateInterface{
				Name: vlanInterface, Type: "vlan", State: "up",
				VLAN: map[string]any{"base-iface": value.parent, "id": value.id},
				IPv4: map[string]any{"enabled": true, "dhcp": true, "auto-dns": false, "auto-routes": true, "auto-gateway": true},
				IPv6: map[string]any{"enabled": true, "dhcp": true, "autoconf": true, "auto-dns": false, "auto-routes": true, "auto-gateway": true},
			}, nmstateInterface{
				Name: vrfInterface, Type: "vrf", State: "up",
				VRF:  map[string]any{"port": []string{vlanInterface}, "route-table-id": value.table},
				IPv4: map[string]any{"enabled": false},
				IPv6: map[string]any{"enabled": false},
			})
	}
	return result, nil
}

func staleVLANs(desired, current nmstateInterfaces) []string {
	wanted := make(map[string]bool)
	for _, entry := range desired.Interfaces {
		wanted[entry.Name] = true
	}
	stale := make(map[string]bool)
	for _, entry := range current.Interfaces {
		if !wanted[entry.Name] && (v2VRFName.MatchString(entry.Name) || v2VLANName.MatchString(entry.Name)) {
			stale[entry.Name] = true
		}
	}
	return append( /*@ perm(1/2), @*/ []string{}, sortedSetKeys(stale)...)
}

func nmstateCommand(parent context.Context, seconds int, executable string, input io.Reader, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(parent, time.Duration(seconds)*time.Second)
	defer cancel()                                                 /*@ as context.CancelSpec @*/
	cmd := exec.CommandContext(ctx, executable, []string(args)...) // #nosec G204 -- pinned nmstatectl with fixed arguments
	cmd.Stdin = input
	result, err := cmd.Output()
	if err != nil {
		detail := strings.TrimSpace(string(result))
		var exit /*@@@*/ *exec.ExitError
		if errors.As(err, &exit) && len(exit.Stderr) != 0 {
			detail = strings.TrimSpace(string(exit.Stderr))
		}
		return nil, fmt.Errorf("nmstatectl %s: %w: %.4000s", args[0], err, detail)
	}
	return result, nil
}

func reconcileVLANs(ctx context.Context, effective vlanEffective, parent, executable string) (map[string]any, error) {
	desired, err := compileVLANs(effective, parent)
	if err != nil {
		return nil, err
	}
	reported, err := nmstateCommand(ctx, 30, executable, nil, "show", "--json")
	if err != nil {
		return nil, err
	}
	var current /*@@@*/ nmstateInterfaces
	if err := json.Unmarshal(reported, &current); err != nil || current.Interfaces == nil {
		return nil, errors.New("nmstatectl show returned an invalid interface list")
	}
	stale := staleVLANs(desired, current)
	names := make([]string, 0, len(desired.Interfaces))
	for _, entry := range desired.Interfaces {
		names = append( /*@ perm(1/2), @*/ names, entry.Name)
	}
	// VRFs reference the VLAN as a port, so delete the VRFs first.
	for _, prefix := range []string{"nv2vrf", "nv2vl"} {
		for _, name := range stale {
			if strings.HasPrefix(name, prefix) {
				desired.Interfaces = append( /*@ perm(1/2), @*/ desired.Interfaces, nmstateInterface{Name: name, State: "absent"})
			}
		}
	}
	data, err := json.Marshal(desired)
	if err != nil {
		return nil, err
	}
	if _, err := nmstateCommand(ctx, 90, executable, bytes.NewReader(data), "apply", "-"); err != nil {
		return nil, err
	}
	slices.Sort(names)
	return map[string]any{"ok": true, "desiredInterfaces": names, "removedInterfaces": stale}, nil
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
	var effective /*@@@*/ vlanEffective
	err := readDescriptor(*path, &effective)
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
