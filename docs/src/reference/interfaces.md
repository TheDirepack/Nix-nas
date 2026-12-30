# Web interfaces and endpoints

All browser routes share one hostname, `nas.identity.publicHost` (default `<nas-hostname>.local`), and each interface lives under its own path. Caddy serves no other name unless a Managed Services V2 route declares a `hostname` exposure. Authentik authenticates every browser route that can reach Cockpit or an application.

Cockpit is reachable only at `/cockpit/`. Managed Services V2 rejects any other route, path or hostname that targets the Cockpit socket, and no other route may use the `/cockpit` prefix.

| Path | Audience | Authority / purpose |
|---|---|---|
| `/setup/` | `nas_admin` (the bootstrap `akadmin` on a fresh appliance), until setup completes | First-start wizard; replaced by the locked-boot routes once setup is complete. |
| `/unlock/` | `nas_admin`, while locked | KeePass password entry for the locked appliance; see [Locked-state unlock](../locked-unlock.md). |
| `/` | Authenticated users | Redirects to the application list of Authentik. The list is filtered, but Caddy makes the decision for each request. |
| `/identity/` | Users/admins | Authentik account, MFA, session, directory, provider, and application administration. |
| `/settings/` | Users | Authentik native user settings. |
| `/settings/syncthing` | `application.syncthing.access` | Authentik flow for the signed-in user's device declarations. |
| `/shares/` | `application.copyparty.files` or admin | CopyParty file browser and native share operations. |
| `/shares/admin/copyparty-config/` | `nas_admin` | Authoritative mutable CopyParty configuration. |
| `/shares/s/…` | Share recipient | CopyParty native token/password share links; authorization is controlled by CopyParty. |
| `/versions/` | `application.copyparty.files` or admin | Older versions of files from the snapshots, read-only and with CopyParty's present access rules. |
| `/shares/dav/` | `application.copyparty.webdav` | CopyParty WebDAV endpoint. `/shares/dav/admin` needs `application.copyparty.admin` or `nas_admin` instead. |
| `/syncthing/` | `application.syncthing.admin` or `nas_admin` | Global upstream Syncthing UI. |
| `/vault/` | Vaultwarden's own sign-in through Authentik, for `application.vaultwarden.access` or `nas_admin` | Vaultwarden web vault and the Bitwarden apps. `/vault/admin` needs `application.vaultwarden.admin` or `nas_admin` instead. |
| `/ups/` | `application.ups-web.admin` or `nas_admin` | NUT web interface, when enabled. |
| `/metrics/` | `nas_admin` | Grafana dashboards. |
| `/victoriametrics/` | `nas_admin` | VictoriaMetrics VMUI and PromQL-compatible APIs with `nas.observability.diagnosticsWeb.enable`. |
| `/alerts/` | `nas_admin` | Upstream Alertmanager UI for alerts and silences with `nas.observability.diagnosticsWeb.enable`. |
| `/notifications/` | Native ntfy credentials | Redirects to the ntfy UI and client API on port 2443. |
| `/mcp/<name>` | Token of Authentik for this agent, from an administrator | [Agents](../admin/agents.md), with `nas.mcp.enable`. `/.well-known/oauth-protected-resource/mcp/<name>` names the sign-in and needs no token. |
| `/cockpit/` | `nas_admin` | Cockpit through Caddy after Authentik authentication and authorization. |
| `/cockpit/cockpit/@localhost/nas/docs/index.html` (Cockpit navigation item) | `nas_admin` | Searchable manual generated for the deployed release, served through the authenticated Cockpit package route. |

Routes compiled out by disabled Nix options do not exist. On-demand services may start when an authorized request arrives; authorization-only capability checks do not themselves grant a feature or application permission.

While locked, the only browser endpoints are Authentik sign-in and the `nas_admin`-gated `/unlock/` page, backed by `nas-unlock-api` on `/run/nas-unlock/unlock.sock`. Console, SSH, or hardware KVM remain the recovery path; see [Locked-state unlock](../locked-unlock.md).
