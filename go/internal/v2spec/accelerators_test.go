package v2spec

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestResolveAcceleratorsCountsEachPhysicalGPUOnce(t *testing.T) {
	const uuid = "GPU-aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
	inventory := Platform{Accelerators: map[string]*GPUInventory{
		"NVIDIA": {
			Selectors: []GPUSelector{
				{Type: "devices", Values: []string{"/dev/nvidia2", "/dev/nvidiactl"}},
				{Type: "cdi", Value: NVIDIASelectorPrefix + uuid},
				{Type: "device", Value: "/dev/nvidia4"},
				{Type: "cdi", Value: NVIDIASelectorPrefix + "4"},
			},
			MinorByUUID: map[string]int{uuid: 2},
			AllSelector: &GPUSelector{Type: "cdi", Value: NVIDIASelectorPrefix + "all"},
		},
	}}
	request := object{"kind": "gpu", "vendor": "any", "quantity": json.Number("2"), "required": true, "mode": "shared"}
	service := object{"runtime": object{"type": "oci"}, "workload": object{"kind": "daemon"}}
	result, selected, err := resolveGPU(service, request, inventory)
	if err != nil || result["vendor"] != "NVIDIA" || len(selected) != 2 {
		t.Fatalf("got %v and %v: %v", result, selected, err)
	}
	if selected[0].Value != NVIDIASelectorPrefix+"4" || selected[1].Value != NVIDIASelectorPrefix+uuid {
		t.Fatalf("unexpected CDI selectors: %v", selected)
	}
	request["quantity"] = json.Number("3")
	if _, _, err := resolveGPU(service, request, inventory); err == nil {
		t.Fatal("the same physical GPU was counted twice")
	}
	request["required"] = false
	if resolved, _, err := resolveGPU(service, request, inventory); err != nil || resolved != nil {
		t.Fatalf("optional shortfall produced %v: %v", resolved, err)
	}
	request["quantity"] = "all"
	_, selected, err = resolveGPU(service, request, inventory)
	if err != nil || len(selected) != 1 || selected[0].Value != NVIDIASelectorPrefix+"all" {
		t.Fatalf("got %v: %v", selected, err)
	}
	inventory.Accelerators["NVIDIA"].MinorByUUID = nil
	if _, _, err := resolveGPU(service, request, inventory); err == nil {
		t.Fatal("UUID without a corresponding physical GPU was accepted")
	}
}

func TestResolveAcceleratorsLimitsExplicitSelectorsByRuntime(t *testing.T) {
	service := object{
		"runtime":  object{"type": "oci"},
		"workload": object{"kind": "session"},
	}
	request := object{
		"kind": "gpu", "vendor": "NVIDIA", "quantity": 1, "required": true,
		"mode": "shared", "device": "nvidia.com/gpu=0",
	}
	if _, _, err := resolveGPU(service, request, Platform{}); err == nil {
		t.Fatal("session runtime was allowed to request CDI")
	}
	request["device"] = "/dev/nvidia0"
	_, selectors, err := resolveGPU(service, request, Platform{})
	if err != nil || len(selectors) != 1 || selectors[0].Values[0] != "/dev/nvidia0" {
		t.Fatalf("got %v: %v", selectors, err)
	}
	request["device"] = "/dev/../outside"
	if _, _, err := resolveGPU(service, request, Platform{}); err == nil {
		t.Fatal("selector escaped /dev")
	}
	request["quantity"] = 2
	if _, _, err := resolveGPU(service, request, Platform{}); err == nil {
		t.Fatal("explicit selector supplied multiple GPUs")
	}
}

func TestResolveAcceleratorsMaterializesWithoutPartialSuccess(t *testing.T) {
	request := object{
		"kind": "gpu", "vendor": "NVIDIA", "quantity": 1, "required": true,
		"mode": "shared", "device": "/dev/nvidia0", "target": "inner",
	}
	service := object{
		"runtime":   object{"type": "compose"},
		"resources": object{"accelerators": []any{request}},
	}
	effective := object{"services": object{"exec": service}, "derived": object{}}
	if err := ResolveAccelerators(effective, Platform{}); err != nil {
		t.Fatal(err)
	}
	resources := items(service["resources"].(object), "accelerators")
	if len(resources) != 1 || resources[0].(object)["device"] != "/dev/nvidia0" || resources[0].(object)["target"] != "inner" {
		t.Fatalf("materialized %v", resources)
	}
	invalid := cloneValue(request).(object)
	invalid["device"] = "not-a-selector"
	service["resources"] = object{"accelerators": []any{request, invalid}}
	original := service["resources"].(object)
	if err := ResolveAccelerators(effective, Platform{}); err == nil {
		t.Fatal("invalid selector was accepted")
	}
	if len(items(original, "accelerators")) != 2 {
		t.Fatal("a failed resolution rewrote the resource requests")
	}
}

func TestAcceleratorSelectorPreferenceByRuntime(t *testing.T) {
	inventory := Platform{Accelerators: map[string]*GPUInventory{
		"NVIDIA": {
			Selectors: []GPUSelector{
				{Type: "devices", Values: []string{"/dev/nvidia0", "/dev/nvidiactl"}},
				{Type: "cdi", Value: NVIDIASelectorPrefix + "0"},
			},
			AllSelector: &GPUSelector{Type: "cdi", Value: NVIDIASelectorPrefix + "all"},
		},
		"AMD": {Selectors: []GPUSelector{{Type: "devices", Values: []string{"/dev/dri/renderD128"}}}},
	}}
	for _, tc := range []struct{ runtime, workload, representation string }{
		{"oci", "daemon", "cdi"},
		{"quadlet", "daemon", "cdi"},
		{"compose", "daemon", "cdi"},
		{"systemd", "daemon", "devices"},
		{"exec", "daemon", "devices"},
		{"python", "daemon", "devices"},
		{"oci", "session", "devices"},
	} {
		t.Run(tc.runtime+"/"+tc.workload, func(t *testing.T) {
			service := object{"runtime": object{"type": tc.runtime}, "workload": object{"kind": tc.workload}}
			request := object{"kind": "gpu", "vendor": "any", "quantity": 1, "required": true, "mode": "shared"}
			result, selectors, err := resolveGPU(service, request, inventory)
			if err != nil || len(selectors) != 1 || selectors[0].Type != tc.representation || result["vendor"] != "NVIDIA" {
				t.Fatalf("got result %v and selectors %v: %v", result, selectors, err)
			}
		})
	}
}

func FuzzCDISelector(f *testing.F) {
	for _, seed := range []string{"nvidia.com/gpu=0", "/dev/nvidia0", "/dev/gpu=0", "a/b=x/y", "", "a/b=x\x00", "a/b=x\n"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, selector string) {
		if !IsCDISelector(selector) {
			return
		}
		kind, qualifier, equal := strings.Cut(selector, "=")
		if !equal || strings.HasPrefix(kind, "/") || strings.Count(kind, "/") != 1 || strings.Contains(qualifier, "/") {
			t.Fatalf("CDI accepted malformed selector %q", selector)
		}
	})
}
