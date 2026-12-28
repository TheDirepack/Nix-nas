# ADR-0008: Applications declare their sign-in

Status: accepted for #339 and #466. Steps 1 to 3 of the work below are implemented.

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
4. `ldap`, which needs one more outpost, and Syncthing's page as its first user.
5. `proxy-basic`. The existing identity routes already are `proxy-headers` and `gate`, so these two need no new block.

## SCIM

`provisioning: scim` stands beside `sso` or alone. The document names the route whose target takes the requests, the path of SCIM at that target and the variable for the token.

- **Who is provisioned.** Authentik's SCIM provider filters users through the bindings of its backchannel application. The provider is the backchannel provider of the application `sso-<service>`, so exactly the members of `application.<service>.access` and `nas_admin` get an account, without a group named anywhere. The filter of groups of the provider is not used: the mapping `NAS SCIM without groups` skips every group, so the application learns no group of the NAS.
- **When an account goes.** Authentik removes the account of a person who left both groups at its next full comparison, which runs every four hours and at each import of the blueprint, and deactivates a disabled account at once. The interval is Authentik's. V2 does not change it, because the schedule is not part of the provider. Where this is too slow, the sign-in of the application ends the session earlier (see below).
- **The token.** HMAC-SHA-256 of `application-sign-in-key` over `scim-token`, a zero byte and the name of the provider. The kind of secret is part of the input, so the token of an application is not its client secret. The application gets it in the file under `/run` that already carries the client secret, and Authentik gets it through the environment of the importer. A missing key stops the generation before anything is written.
- **The way to the application.** Authentik is a program on the host and the application can be in an isolated container, whose published port only Caddy may open. Caddy therefore answers on `127.0.0.1:1017` and sends `/<service>/...` to the SCIM path at the target of the named route. No other site and no other address is involved: the application needs no public route for SCIM, and the LAN cannot reach it. The nftables table `nas-loopback-guard` lets only `root` and the user of Authentik connect. That user has a fixed number (399), because the table names users by number. The application checks the token itself.
- **Fail closed.** A provider is removed with its application. A missing key, a missing route or an unknown mode stops the generation. A token that the application does not check makes SCIM useless, never a way in: the door gives no access to anything but the SCIM path.

## Consequences

- An application that signs users in itself needs no identity route in front of its pages. A path that it cannot protect keeps one.
- Sessions inside an application can outlive the membership. Each application says so in its own documentation.
