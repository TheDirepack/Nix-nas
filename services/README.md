# Shared policy data

`nas_policy/` holds data that both the Nix modules and the Go control plane read:

| File | Use |
|---|---|
| `identity-headers.json` | The identity headers that Caddy removes from requests and accepts from Authentik. |
| `copyparty-routes.json` | The addresses of CopyParty and the capability that each one needs. |
| `proxy-policy.caddy` | What every Caddy site shares: the answer to probes, the request headers and the cookies that no backend may get from a client. |
