# Control-plane policy data

The control plane is Go; see the [code map](../docs/development/code-map.md) for the installed commands, the [Go multicall binary](../go/cmd/nas-v2/) and the [V3 compiler](../go/internal/v2spec/). This directory holds no Python.

`nas_policy/` holds data consumed by Nix modules and the Go projectors:

| File | Consumer |
|---|---|
| `identity-headers.json` | Trusted identity header registry for Caddy projection and the Nix Caddy helpers |
| `proxy-probes.caddy` | Probe policy snippet embedded in the bootstrap and managed Caddy configuration |

Managed Services V2 is compiler-driven: request authorization belongs to Caddy and Authentik, and service lifecycle is projected into native systemd, Podman and libvirt mechanisms rather than owned by a resident controller. There is no supported V1 feature-state or managed-service compatibility layer.

Do not reintroduce a resident Managed Services controller, request-time authorization server, idle reaper, mutable V2 identity database, V1 compatibility authority, or application-name branches in generic adapters. Firewalld projection emits one JSON native-object manifest; the guarded apply executes the corresponding `firewall-cmd` operations immediately after nmstate and before systemd activation.
