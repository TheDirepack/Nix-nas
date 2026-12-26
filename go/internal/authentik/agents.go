package authentik

import (
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/agentrule"
	"github.com/TheDirepack/Nix-nas/go/internal/agents"
	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
)

const (
	// AgentScope is the scope whose claims identify a token of an agent.
	AgentScope = "nas"
	// agentPolicy refuses a sign-in without PKCE. The clients are public, so
	// nothing else binds a code to the program that asked for it.
	agentPolicy = "nas-mcp-pkce"
)

// agentClients returns the enabled agents by the name of their client.
func agentClients(settings map[string]agents.Agent) map[string]agents.Agent {
	clients := map[string]agents.Agent{}
	for id, agent := range settings {
		if name, ok := agentrule.ClientName(id); ok && agent.Enabled {
			clients[name] = agent
		}
	}
	return clients
}

const agentPolicyEntry = `  - model: authentik_policies_expression.expressionpolicy
    state: present
    identifiers:
      name: ` + agentPolicy + `
    attrs:
      expression: |
        return bool(request.context.get("oauth_code_challenge")) and request.context.get("oauth_code_challenge_method") == "S256"
`

// renderAgent writes the client of one agent. Its tokens are good for the MCP
// server only: the claim names the agent, and no other provider has it. Every
// use of a token evaluates the claims again, so they follow the account.
func renderAgent(output io.Writer, name string, agent agents.Agent) error {
	id, ok := agentrule.ClientOwner(name)
	if !ok {
		return fmt.Errorf("%q is no client of an agent", name)
	}
	title, err := quotedBlueprint(agent.Title)
	if err != nil {
		return err
	}
	var redirects strings.Builder
	for _, address := range agent.Redirects {
		quoted, err := quotedBlueprint(address)
		if err != nil {
			return err
		}
		fmt.Fprintf(&redirects, "        - matching_mode: strict\n          url: %s\n", quoted)
	}
	_, err = fmt.Fprintf(output, `  - model: authentik_providers_oauth2.scopemapping
    state: present
    identifiers:
      name: %[1]q
    attrs:
      scope_name: %[2]s
      description: Manage the NAS as far as its administrator allows
      expression: |
        return {
            "nas_agent": %[3]q,
            "preferred_username": request.user.username,
            "nas_administrator": request.user.is_active and ak_is_group_member(request.user, name=%[4]q),
        }
  - model: authentik_providers_oauth2.oauth2provider
    state: present
    identifiers:
      client_id: %[1]q
    attrs:
      name: %[1]q
      client_type: public
      grant_types:
        - authorization_code
        - refresh_token
      access_token_validity: minutes=%[5]d
      refresh_token_validity: days=30
      authorization_flow: !Find [authentik_flows.flow, [slug, default-provider-authorization-explicit-consent]]
      invalidation_flow: !Find [authentik_flows.flow, [slug, default-provider-invalidation-flow]]
      signing_key: !Find [authentik_crypto.certificatekeypair, [name, authentik Self-signed Certificate]]
      redirect_uris:
%[6]s      property_mappings:
        - !Find [authentik_providers_oauth2.scopemapping, [managed, goauthentik.io/providers/oauth2/scope-openid]]
        - !Find [authentik_providers_oauth2.scopemapping, [managed, goauthentik.io/providers/oauth2/scope-offline_access]]
        - !Find [authentik_providers_oauth2.scopemapping, [name, %[1]q]]
  - model: authentik_core.application
    state: present
    identifiers:
      slug: %[1]q
    attrs:
      name: %[7]s
      meta_launch_url: "blank://blank"
      provider: !Find [authentik_providers_oauth2.oauth2provider, [client_id, %[1]q]]
      policy_engine_mode: all
  - model: authentik_policies.policybinding
    state: present
    identifiers:
      target: !Find [authentik_core.application, [slug, %[1]q]]
      order: 0
    attrs:
      group: !Find [authentik_core.group, [name, %[4]q]]
      enabled: true
      negate: false
  - model: authentik_policies.policybinding
    state: present
    identifiers:
      target: !Find [authentik_core.application, [slug, %[1]q]]
      order: 1
    attrs:
      policy: !Find [authentik_policies_expression.expressionpolicy, [name, %[8]s]]
      enabled: true
      negate: false
`, name, AgentScope, id, nascommon.AdminGroup, agent.TokenMinutes, redirects.String(), title, agentPolicy)
	return err
}

// AgentIssuer is the address of the authorization server of one agent.
func AgentIssuer(origin, authentikPath, id string) (string, bool) {
	name, ok := agentrule.ClientName(id)
	return origin + "/" + strings.Trim(authentikPath, "/") + "/application/o/" + name + "/", ok
}

func isAgentClient(name string) bool {
	_, ok := agentrule.ClientOwner(name)
	return ok
}

// withAgents adds the clients to the names of the applications.
func withAgents(names []string, clients map[string]agents.Agent) []string {
	for name := range clients {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}
