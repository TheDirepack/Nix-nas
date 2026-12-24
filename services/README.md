# Shared policy data

`nas_policy/` holds data that both the Nix modules and the Go control plane read:

| File | Use |
|---|---|
| `identity-headers.json` | The identity headers that Caddy removes from requests and accepts from Authentik. |
| `proxy-probes.caddy` | The probe rules in the bootstrap and the managed Caddy configuration. |
