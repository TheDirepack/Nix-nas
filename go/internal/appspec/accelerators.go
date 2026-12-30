package appspec

import (
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/firewallrule"
	"github.com/TheDirepack/Nix-nas/go/internal/inputrule"
)

const NVIDIASelectorPrefix = "nvidia.com/gpu="

type GPUSelector struct {
	Type   string   `json:"type"`
	Value  string   `json:"value,omitempty"`
	Values []string `json:"values,omitempty"`
}

type GPUInventory struct {
	Configured  bool           `json:"configured"`
	Selectors   []GPUSelector  `json:"selectors"`
	MinorByUUID map[string]int `json:"minorByUuid,omitempty"`
	AllSelector *GPUSelector   `json:"allSelector,omitempty"`
}

// Port is a port of a service of the appliance.
type Port struct {
	Service  string `json:"service"`
	Protocol string `json:"protocol"`
	Port     int    `json:"port"`
}

type Platform struct {
	SchemaVersion int                      `json:"schemaVersion"`
	Capabilities  map[string]bool          `json:"capabilities"`
	Accelerators  map[string]*GPUInventory `json:"accelerators"`
	// Networks are those of the appliance beside the LAN.
	Networks map[string]firewallrule.Network `json:"networks,omitempty"`
	// Ports are those that services of the appliance open on the LAN because of
	// its configuration, beside the fixed ones of firewallrule.
	Ports []Port `json:"ports,omitempty"`
	// PublicHost is the name of the appliance, with its port if it has one.
	PublicHost string `json:"publicHost,omitempty"`
	// AuthentikPath is the path of Authentik below this name.
	AuthentikPath string       `json:"authentikPath,omitempty"`
	StoragePaths  StoragePaths `json:"storagePaths,omitzero"`
}

// IsCDISelector reports whether a value is a fully qualified CDI device name.
func IsCDISelector(value string) bool {
	_, _, ok := inputrule.CDI(value)
	return ok
}

func cleanSelector(selector GPUSelector, cdiAllowed bool) (GPUSelector, bool) {
	switch selector.Type {
	case "cdi":
		return GPUSelector{Type: "cdi", Value: selector.Value}, cdiAllowed && IsCDISelector(selector.Value)
	case "device":
		selector.Values = []string{selector.Value}
	case "devices":
	default:
		return GPUSelector{}, false
	}
	paths := make([]string, 0, len(selector.Values))
	for _, raw := range selector.Values {
		path, err := absolutePath(raw, "$.accelerators.selectors")
		if err != nil || !strings.HasPrefix(path, "/dev/") {
			return GPUSelector{}, false
		}
		if !slices.Contains(paths, path) {
			paths = append(paths, path)
		}
	}
	return GPUSelector{Type: "devices", Values: paths}, len(paths) != 0
}

func (selector GPUSelector) key() string {
	if selector.Type == "cdi" {
		return "cdi:" + selector.Value
	}
	return "devices:" + strings.Join(selector.Values, "\x00")
}

// gpuNumber drops leading zeros, so one GPU has one identity.
func gpuNumber(digits string) (string, bool) {
	if !inputrule.Word(digits, inputrule.Digits, inputrule.Digits, len(digits)) {
		return "", false
	}
	return cmp.Or(strings.TrimLeft(digits, "0"), "0"), true
}

func (selector GPUSelector) identity(minors map[string]int) (string, error) {
	if selector.Type == "cdi" {
		if uuid, found := strings.CutPrefix(selector.Value, NVIDIASelectorPrefix); found && strings.HasPrefix(uuid, "GPU-") &&
			inputrule.Word(uuid[4:], inputrule.HexHyphen, inputrule.HexHyphen, len(uuid)) {
			minor, present := minors[uuid]
			if !present || minor < 0 || minor > 254 {
				return "", fmt.Errorf("UUID CDI selector %q has no valid minorByUuid entry", selector.Value)
			}
			return "gpu:" + strconv.Itoa(minor), nil
		}
		if slash, equals, ok := inputrule.CDI(selector.Value); ok && selector.Value[slash+1:equals] == "gpu" {
			if number, ok := gpuNumber(selector.Value[equals+1:]); ok {
				return "gpu:" + number, nil
			}
		}
	} else {
		for _, path := range selector.Values {
			if digits, found := strings.CutPrefix(path, "/dev/nvidia"); found {
				if number, ok := gpuNumber(digits); ok {
					return "gpu:" + number, nil
				}
			}
		}
	}
	return selector.key(), nil
}

func selectVendor(inventory Platform, requested string, cdiAllowed bool) (string, []GPUSelector, *GPUSelector, error) {
	vendors := []string{requested}
	if requested == "any" {
		vendors = []string{"NVIDIA", "AMD", "Intel"}
	}
	for _, vendor := range vendors {
		raw := inventory.Accelerators[vendor]
		if raw == nil {
			continue
		}
		var candidates []GPUSelector
		for _, selector := range raw.Selectors {
			if cleaned, ok := cleanSelector(selector, cdiAllowed); ok {
				candidates = append(candidates, cleaned)
			}
		}
		slices.SortFunc(candidates, func(a, b GPUSelector) int { return cmp.Compare(a.key(), b.key()) })
		var selected []GPUSelector
		seen := make(map[string]bool)
		for _, candidate := range candidates {
			id, err := candidate.identity(raw.MinorByUUID)
			if err != nil {
				return "", nil, nil, err
			}
			if !seen[id] {
				selected = append(selected, candidate)
				seen[id] = true
			}
		}
		if len(selected) != 0 {
			var all *GPUSelector
			if raw.AllSelector != nil {
				if cleaned, ok := cleanSelector(*raw.AllSelector, cdiAllowed); ok {
					all = &cleaned
				}
			}
			return vendor, selected, all, nil
		}
	}
	return requested, nil, nil, nil
}

func gpuQuantity(raw any) int {
	switch value := raw.(type) {
	case int:
		return value
	case json.Number:
		quantity, err := strconv.ParseUint(string(value), 10, 31)
		if err == nil {
			return int(quantity)
		}
		return 1<<31 - 1
	default:
		return 0
	}
}

func resolveGPU(service object, request object, inventory Platform) (object, []GPUSelector, error) {
	kind := service["runtime"].(object)["type"]
	if kind == "vm" {
		return cloneValue(request).(object), nil, nil
	}
	cdiAllowed := kind == "compose" || kind == "quadlet" || kind == "python" ||
		(kind == "oci" && service["workload"].(object)["kind"] != "session")
	vendor := request["vendor"].(string)
	all := request["quantity"] == "all"
	quantity := gpuQuantity(request["quantity"])
	var selectors []GPUSelector
	if explicit, ok := request["device"].(string); ok {
		if quantity != 1 {
			return nil, nil, fmt.Errorf("explicit GPU devices require quantity=1")
		}
		kind := "cdi"
		if strings.HasPrefix(explicit, "/dev/") {
			kind = "device"
		}
		parsed, ok := cleanSelector(GPUSelector{Type: kind, Value: explicit}, cdiAllowed)
		if !ok {
			return nil, nil, fmt.Errorf("GPU selector is invalid for this runtime")
		}
		selectors = []GPUSelector{parsed}
	} else {
		var allSelector *GPUSelector
		var err error
		vendor, selectors, allSelector, err = selectVendor(inventory, vendor, cdiAllowed)
		if err != nil {
			return nil, nil, err
		}
		if all && allSelector != nil {
			selectors = []GPUSelector{*allSelector}
		} else if !all && len(selectors) > quantity {
			selectors = selectors[:quantity]
		}
	}
	if len(selectors) == 0 || (!all && len(selectors) < quantity) {
		if request["required"] == true {
			return nil, nil, fmt.Errorf("requires unavailable GPU request")
		}
		return nil, nil, nil
	}
	result := object{
		"kind": "gpu", "vendor": vendor, "required": request["required"], "mode": "shared", "selectors": selectors,
	}
	if target := request["target"]; target != nil {
		result["target"] = target
	}
	return result, selectors, nil
}

// ResolveAccelerators selects the devices of every enabled application. An
// application that tolerate accepts gets none when its GPU is absent.
func ResolveAccelerators(effective map[string]any, inventory Platform, tolerate Tolerate) error {
	services := effective["services"].(object)
	resolved := make(object, len(services))
	type selection struct{ resolved, resources []any }
	results := make(map[string]selection, len(services))
	for _, id := range slices.Sorted(maps.Keys(services)) {
		service := services[id].(object)
		requests := items(service["resources"].(object), "accelerators")
		if service["enabled"] == false {
			requests = nil
		}
		gpus, materialized := make([]any, 0), make([]any, 0)
		for index, value := range requests {
			result, selectors, err := resolveGPU(service, value.(object), inventory)
			if err != nil {
				path := fmt.Sprintf("$.services.%s.resources.accelerators[%d]", id, index)
				err = documentError("accelerator", path, err)
				if tolerate != nil && tolerate(id, err) {
					gpus, materialized = []any{}, []any{}
					break
				}
				return err
			}
			if result == nil {
				continue
			}
			gpus = append(gpus, result)
			if result["mode"] == "passthrough" {
				materialized = append(materialized, cloneValue(result))
				continue
			}
			for _, selector := range selectors {
				values := selector.Values
				if selector.Type == "cdi" {
					values = []string{selector.Value}
				}
				for _, device := range values {
					entry := object{"kind": "gpu", "vendor": result["vendor"], "quantity": 1, "required": true, "mode": "shared", "device": device}
					if target := result["target"]; target != nil {
						entry["target"] = target
					}
					materialized = append(materialized, entry)
				}
			}
		}
		results[id] = selection{resolved: gpus, resources: materialized}
	}
	for id, result := range results {
		services[id].(object)["resources"].(object)["accelerators"] = result.resources
		resolved[id] = result.resolved
	}
	effective["derived"].(object)["accelerators"] = resolved
	return nil
}
