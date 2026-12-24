package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/caddy"
	"github.com/TheDirepack/Nix-nas/go/internal/inputrule"
	"github.com/TheDirepack/Nix-nas/go/internal/nativerule"
	"github.com/TheDirepack/Nix-nas/go/internal/routerule"
	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
)

func runCaddyProject(args []string, input io.Reader, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("caddy-project", flag.ContinueOnError)
	flags.SetOutput(stderr)
	upstream := flags.String("authentik-upstream", "127.0.0.1:1022", "Authentik outpost address")
	identityPath := flags.String("authentik-path", "/identity/", "Authentik path")
	lanHost := flags.String("lan-host", "nas.local", "appliance hostname")
	identityRegistry := flags.String("identity-headers", "", "trusted identity header registry")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return 2
	}
	policy := caddy.Policy{Upstream: *upstream}
	if !inputrule.Hostname(*lanHost) || !nativerule.SafeCaddyWord(*upstream) ||
		!strings.HasPrefix(*identityPath, "/") || !nativerule.SafeDirectiveValue(*identityPath) {
		fmt.Fprintln(stderr, "invalid appliance hostname, Authentik upstream or Authentik path")
		return 2
	}
	err := statefile.ReadDescriptor(*identityRegistry, &policy.IdentityHeaders)
	if err == nil && (!routerule.Covers(policy.IdentityHeaders) || slices.ContainsFunc(policy.IdentityHeaders, func(header string) bool {
		return !nativerule.SafeHeaderName(header)
	})) {
		err = errors.New("invalid trusted identity header registry")
	}
	var state caddy.State
	if err == nil {
		raw, readErr := io.ReadAll(io.LimitReader(input, statefile.MaxBytes+1))
		if readErr != nil || len(raw) > statefile.MaxBytes || json.Unmarshal(raw, &state) != nil {
			err = errors.New("invalid Caddy projection input")
		}
	}
	if err == nil {
		var output string
		output, err = policy.Render(state, *lanHost)
		if err == nil {
			_, err = io.WriteString(stdout, output)
		}
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}
