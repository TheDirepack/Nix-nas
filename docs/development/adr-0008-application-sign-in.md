# ADR-0008: Applications declare their sign-in

Status: accepted for #339. Steps 1 and 2 of the work below are implemented.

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
3. `provisioning: scim` for applications that take accounts from Authentik.
4. `ldap`, which needs one more outpost, and Syncthing's page as its first user.
5. `proxy-basic`. The existing identity routes already are `proxy-headers` and `gate`, so these two need no new block.

## Consequences

- An application that signs users in itself needs no identity route in front of its pages. A path that it cannot protect keeps one.
- Sessions inside an application can outlive the membership. Each application says so in its own documentation.
