package appmodel

import (
	"encoding/json"
	"fmt"
	"slices"

	"github.com/TheDirepack/Nix-nas/go/internal/workloadrule"
)

type PythonRuntime struct {
	Entrypoint struct {
		Module, Script string
		Args           []string
	}
	RequireHashes *bool
	Environment   map[string]string
	UID, GID      uint32
	Restart       string
}

type StorageResource struct {
	Path, PathTemplate, Scope string
}

type CredentialResource struct {
	Path     string
	Required *bool
}

type Resources struct {
	CPUQuotaPercent *float64
	MemoryHighBytes json.Number
	MemoryMaxBytes  json.Number
	PidsMax         json.Number
	Accelerators    []struct {
		Mode, Device string
		Quantity     json.RawMessage
		Target       *string
	}
}

type Sandbox struct {
	Mode, UserNamespace               string
	ReadOnlyRoot, NoNewPrivileges     *bool
	WritablePaths                     []string
	AddCapabilities, DropCapabilities []string
	Tmpfs                             []struct {
		Path      string
		SizeBytes json.Number
	}
}

type Service struct {
	Workload struct {
		Kind      string
		Schedules []json.RawMessage
	}
	Runtime struct {
		Type, Image, Pull, Source string
		Command                   []string
		PythonRuntime
	}
	Dependencies []Dependency
	Readiness    json.RawMessage
	Resources    Resources
	Sandbox      Sandbox
	Storage      []struct{ Resource, MountPath, Access, Target string }
	Credentials  []struct{ Credential, Use, MountPath, Target string }
}

// SignInDirectory holds the key of the application sign-ins and what is derived
// from it. It belongs to the secrets that a lock removes.
const SignInDirectory = "/run/nas-secret-runtime/live/sign-in"

// SignIn is the derived sign-in of one application in Authentik.
type SignIn struct {
	// Name is the slug, the client ID and the name of the provider.
	Name string `json:"name"`
	// File receives the variables that Environment names.
	File        string           `json:"file"`
	Callbacks   []SignInCallback `json:"callbacks"`
	Environment struct {
		Issuer       string `json:"issuer"`
		ClientID     string `json:"clientId"`
		ClientSecret string `json:"clientSecret"`
	} `json:"environment"`
}

// SignInCallback is an address to which Authentik may return the browser. An
// empty host is the name of the appliance.
type SignInCallback struct {
	Host string `json:"host"`
	Path string `json:"path"`
}

type Dependency struct{ Service, Condition string }

type State struct {
	StorageResources map[string]StorageResource
	Credentials      map[string]CredentialResource
	Services         map[string]Service
}

// Capabilities returns the Linux capabilities of the classes in
// addCapabilities. A class that the compiler would refuse is refused here too.
// In a container, dropCapabilities takes names out of a class.
func (sandbox Sandbox) Capabilities(container, isolated bool) ([]string, error) {
	var names []string
	for _, class := range sandbox.AddCapabilities {
		granted, ok := workloadrule.Grants(class, container, isolated, container && sandbox.OwnUsers())
		if !ok {
			return nil, fmt.Errorf("sandbox capability class %q is not available to this application", class)
		}
		names = append(names, granted...)
	}
	if !container {
		return names, nil
	}
	return slices.DeleteFunc(names, func(name string) bool { return slices.Contains(sandbox.DropCapabilities, name) }), nil
}

// OwnUsers reports whether root in the container is an unprivileged host user.
// A document that names no user namespace gets one of its own.
func (sandbox Sandbox) OwnUsers() bool { return sandbox.UserNamespace != "host" }
