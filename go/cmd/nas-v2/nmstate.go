package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"maps"
	"regexp"
	"slices"
	"strconv"
)

var vlanParentName = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,15}$`)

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
	for _, key := range slices.Sorted(maps.Keys(effective.Services)) {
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
		value := binding{id: id, parent: parent, table: 1_000_000_000 + number%3_000_000_000}
		if other, exists := bindings[key]; exists && other != value {
			return nmstateInterfaces{}, errors.New("network VLAN binding collision")
		}
		bindings[key] = value
	}
	result := nmstateInterfaces{Interfaces: make([]nmstateInterface, 0, 2*len(bindings))}
	names := make(map[string]bool)
	for _, key := range slices.Sorted(maps.Keys(bindings)) {
		value := bindings[key]
		vlanInterface, vrfInterface := "nv2vl"+key[:8], "nv2vrf"+key[:7]
		if names[vlanInterface] || names[vrfInterface] {
			return nmstateInterfaces{}, errors.New("network VLAN interface name collision")
		}
		names[vlanInterface], names[vrfInterface] = true, true
		result.Interfaces = append(result.Interfaces,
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
