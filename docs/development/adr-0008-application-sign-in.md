# ADR-0008: Applications declare their sign-in

Status: accepted and implemented for #339 and #466. Steps 1 to 5 of the work below are implemented.

## Context

V2 creates the groups of an application and can put the sign-in of Authentik in front of a route. An application that supports single sign-on itself still needs hand-written Nix, as Vaultwarden does.

## Decision

A service may have a block `identity`. It names what the application supports; V2 derives everything else.

- **Authentik does the work.** The generated blueprint gets the provider, its application and the bindings. V2 implements no login, no token handling and no account list.
- **Access is not a setting.** Only `application.<service>.access` and `nas_admin` are bound. A document cannot name a group. The application learns only its own capabilities, as the claim `groups`.
- **Redirect addresses are derived.** The document gives paths. V2 joins each one with the address of a route of the same service, and refuses a path that no such route serves. Matching is always strict.
- **Secrets are derived, not stored one by one.** KeePassXC holds one key for all applications. The client secret is HMAC-SHA-256 of that key over the kind of secret and the name of the provider, so an application that is added while the NAS runs needs no write to the vault. A new key changes the secrets of all applications together.
- **The document names environment variables, not values.** V2 writes the issuer, the client ID and the client secret into a root-only file under `/run`, with the variable names that the document gives. The file never enters a generation or the Nix store.
- **A container reaches Authentik and nothing else.** All containers with a sign-in join one internal network with a fixed address of the host. The public name of the NAS leads there. Caddy answers on that network only below `application/o/`. The document needs no setting for it, and the other network settings of the application do not change.
- **The appliance's own pages stay as they are.** Grafana, Cockpit and the monitoring pages are no V2 services. They keep the sign-in of the appliance.

## Order of work

1. `sso: oidc`, where the application creates an account at the first sign-in, and Vaultwarden as its first user.
2. The way from an isolated container to Authentik: name, certificate and the one port it needs. Without it OIDC works only for applications that run on the host.
3. `provisioning: scim` for applications that take accounts from Authentik. Done; see below.
4. `ldap`, which needs one more outpost. Done; see below.
5. `proxy-basic`. Done; see below. The existing identity routes already are `proxy-headers` and `gate`, so these two need no new block.

## SCIM

`provisioning: scim` stands beside `sso` or alone. The document names the route whose target takes the requests, the path of SCIM at that target and the variable for the token.

- **Who is provisioned.** Authentik's SCIM provider filters users through the bindings of its backchannel application. The provider is the backchannel provider of the application `sso-<service>`, so exactly the members of `application.<service>.access` and `nas_admin` get an account, without a group named anywhere. The filter of groups of the provider is not used: the mapping `NAS SCIM without groups` skips every group, so the application learns no group of the NAS.
- **When an account goes.** Authentik removes the account of a person who left both groups at its next full comparison, which runs every four hours and at each import of the blueprint, and deactivates a disabled account at once. The interval is Authentik's. V2 does not change it, because the schedule is not part of the provider. Where this is too slow, the sign-in of the application ends the session earlier (see below).
- **The token.** HMAC-SHA-256 of `application-sign-in-key` over `scim-token`, a zero byte and the name of the provider. The kind of secret is part of the input, so the token of an application is not its client secret. The application gets it in the file under `/run` that already carries the client secret, and Authentik gets it through the environment of the importer. A missing key stops the generation before anything is written.
- **The way to the application.** Authentik is a program on the host and the application can be in an isolated container, whose published port only Caddy may open. Caddy therefore answers on `127.0.0.1:1017` and sends `/<service>/...` to the SCIM path at the target of the named route. No other site and no other address is involved: the application needs no public route for SCIM, and the LAN cannot reach it. The nftables table `nas-loopback-guard` lets only `root` and the user of Authentik connect. That user has a fixed number (399), because the table names users by number. The application checks the token itself.
- **Fail closed.** A provider is removed with its application. A missing key, a missing route or an unknown mode stops the generation. A token that the application does not check makes SCIM useless, never a way in: the door gives no access to anything but the SCIM path.

## LDAP

`sso: ldap` lets an application authenticate users by LDAP simple bind against Authentik's own LDAP outpost (`pkgs.authentik-outposts.ldap`). The document names the two environment variables that receive the outpost URL and the derived base DN (`ldapUrl`, `ldapBaseDn`).

- **Per-application directory and bindings.** Each application gets its own provider `ldap.<service>` with unique base DN `dc=<service>,dc=nas` attached to `sso-<service>` (bound only to `application.<service>.access` and `nas_admin`), with `bind_mode: direct` and `search_mode: direct` so disabled accounts and group removals take effect on the very next bind.
- **Shared outpost and derived token.** One V2-managed outpost `nas-ldap` serves all enabled LDAP providers. Its API token (`nas-outpost-ldap`) is derived by HMAC-SHA-256 of `application-sign-in-key` over `outpost-token`, a zero byte and `nas-ldap`, written to a root-only file under `/run/nas-secret-runtime/live/sign-in/outpost-ldap.env`, and injected into the blueprint via `!Env`. When no enabled application uses `sso: ldap`, the outpost unit stops and the blueprint retires the token and outpost.
- **Network confinement.** `nas-authentik-ldap-outpost.service` listens only on `127.0.0.1:1018` (`IPAddressAllow=127.0.0.1`, `AUTHENTIK_LISTEN__LDAPS=""`, `AUTHENTIK_LISTEN__METRICS=""`). Isolated containers reach it on `192.0.2.1:1018` over the shared sign-in bridge via `nas-authentik-ldap-signin.socket` (`systemd-socket-proxyd`, `FreeBind=true`), permitted by `firewalld` (`firewallrule.AdmitSignIn`, `GOBRA-FW-09`). LDAP never listens on the LAN. Both units carry `PartOf=nas-protected-services.target`.
- **Why Syncthing does not use `sso: ldap`.** Syncthing's `application.syncthing.access` capability is granted to every user who syncs a personal folder, whereas the Syncthing web UI (`/syncthing/`) is a single-tenant administrator console restricted to `application.syncthing.admin` and `nas_admin`. Binding Syncthing's UI to `sso: ldap` (`application.syncthing.access`) would expose every user's synced folders to all sync users, replace single sign-on with a second password prompt without passkeys, and require XML configuration instead of environment variables. Syncthing therefore stays behind Caddy `auth.mode: identity` (`capability: admin`). Jellyfin lives in the external `Nix-nas-presets` repository rather than being bundled here; `tests/vm/sign-in-app.py` exercises `sso: ldap` end-to-end in the VM suite.

## Proxy Basic

`sso: proxy-basic` lets Caddy send HTTP Basic credentials from per-user Authentik attributes to applications that support only HTTP Basic authentication. The document names the single-hostname route (`basicRoute`) that receives the `Authorization` header; no secrets or environment files are delivered to the application itself.

- **Single-hostname route and dedicated outpost.** Authentik's `ProxyServer` indexes applications strictly by `externalHost.Host`, and the appliance hostname is already owned by `NAS Portal` on the embedded outpost (`127.0.0.1:1022`). Each `sso: proxy-basic` application therefore binds one single-hostname route (`auth.mode: upstream`, no static `Authorization` header) to its own `authentik_providers_proxy.proxyprovider` (`proxy.<service>`, `mode: forward_single`, `external_host: https://<host>`, `basic_auth_enabled: true`, `intercept_header_auth: false`) attached to `sso-<service>` (bound only to `application.<service>.access` and `nas_admin`). All five Authentik OAuth2/proxy scope mappings (`scope-openid`, `scope-email`, `scope-profile`, `scope-entitlements`, `scope-proxy`) are assigned explicitly in the blueprint so Authentik includes groups and user attributes.
- **Dedicated outpost and derived token.** One V2-managed proxy outpost `nas-proxy-basic` (`pkgs.authentik-outposts.proxy`) serves all enabled `sso: proxy-basic` providers on `127.0.0.1:1019` (`IPAddressAllow=127.0.0.1`, `AUTHENTIK_LISTEN__HTTPS=""`, `AUTHENTIK_LISTEN__METRICS=""`, `PartOf=nas-protected-services.target`). `nas-loopback-guard` admits only `root` and `caddy` to `127.0.0.1:1019`. Its API token (`nas-outpost-proxy-basic`) is derived by HMAC-SHA-256 of `application-sign-in-key` over `outpost-token`, a zero byte and `nas-proxy-basic`, written to `/run/nas-secret-runtime/live/sign-in/outpost-proxy-basic.env`. When no enabled application uses `sso: proxy-basic`, the outpost unit stops and the blueprint retires the token and outpost.
- **Derived per-service attribute names.** User attributes are derived as `nas.basic.<service>.username` and `nas.basic.<service>.password` (`routerule.BasicAuthAttributes`) rather than configurable strings in the document, so one application cannot request another application's Basic credentials.
- **Fail closed and header hygiene.** Caddy strips any client-supplied `Authorization` and identity headers before `forward_auth` to `127.0.0.1:1019`, enforces `X-Authentik-Username`, `X-Authentik-Groups` (`application.<service>.access` or `nas_admin`), and an `Authorization` header matching `^Basic[[:space:]]+[A-Za-z0-9+/]+=*$` (`routerule.DenyWithoutBasicAuth`, returning `403` when the user has no password attribute), then strips all `X-Authentik-*` / `Remote-*` headers and `authentik_*` cookies before proxying, with `stream_timeout 8h`. `tests/vm/sign-in-app.py` exercises `sso: proxy-basic` end-to-end in the VM suite.

## Consequences

- An application that signs users in itself needs no identity route in front of its pages. A path that it cannot protect keeps one.
- Sessions inside an application can outlive the membership. Each application says so in its own documentation.
