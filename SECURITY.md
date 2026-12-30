# Security model

## Report a vulnerability

Do not open a public issue for a vulnerability. Use **Report a vulnerability** on the [Security tab](https://github.com/TheDirepack/Nix-nas/security) of the repository, which sends a private report to the maintainers. Say which release or commit is affected and how to reproduce the problem.

Only the newest release is supported. [Releases](docs/development/releases.md) describes supported versions, emergency updates, and how to verify a download.

## Trust boundaries

- Authentik is authoritative for users, credentials, MFA, groups, and application policy.
- CopyParty is authoritative for volumes, paths, ACLs, flags, quotas, indexing, and native share links.
- Caddy is the only trusted reverse proxy. It deletes client-supplied identity headers before forward authentication.
- Syncthing's global UI is administrator-only; user declarations are limited to an Authentik attribute and reconciled into the reserved `nas-*` namespace.
- Cockpit and privileged appliance commands remain restricted to the trusted administrators.
- KeePassXC is authoritative for machine secrets; runtime material lives under `/run/nas-secrets`.

## KeePass unlock

The KDBX password is entered for each `nas-secrets` operation. It is supplied to `keepassxc-cli` through standard input rather than a command-line argument. Runtime files use restrictive modes and disappear on reboot or `nas-secrets stop`.

## Authentik token separation

The bootstrap token exists only to initialize Authentik. Normal automation should use a dedicated scoped token. `nas-secrets activate` warns when both values are equal, and `nas-secrets check-authentik-token`/`nas-identity-sync verify-token` help verify the migration without printing credentials.

## Superuser policy

`nas_admin` intentionally remains the only Authentik superuser group. The identity synchronizer requires at least one enabled explicit member; one is bootstrapped by default and additional fully trusted members are allowed. Ordinary users do not receive Cockpit, the global Syncthing UI, CopyParty configuration volume, or application administration.

Cockpit gives a root-equivalent host session, so only `nas_admin` members can open it. Services that V2 manages can never claim its path or its socket.

## Default-deny capability authorization

`nas_users` is an identity baseline, not an access grant. Identity-protected V2 routes require the configured `application.<service>.<capability>` group or `nas_admin`, after successful Authentik forward authentication. V2 ensures capability objects exist but does not assign users. Retired `nas_allow_*` and `nas_deny_*` groups are not the V2 route authorization contract. Disabled-account policy belongs to Authentik and the identity synchronizer.

## CopyParty authorization

Caddy passes authenticated `Remote-User` and `Remote-Groups` headers only after Authentik forward authentication and the route's configured V2 capability check. CopyParty ACLs remain the final authority for files and shares.

CopyParty flags are not filtered through a custom semantic allowlist because only the trusted administrators can change authoritative configuration. Ordinary users may use native share links only where CopyParty's volume ACLs and share flags allow them.

The project no longer creates root-owned structural share trees or performs custom symlink/path policy for shares. Administrators must configure valid paths in CopyParty and should avoid exposing mutable configuration paths to ordinary users.

## Authentik self-service fields

The bundled flow writes `attributes.nasSyncthingDevices` for the authenticated account and uses a User Write stage configured not to create accounts. This is data declaration, not direct access to the Syncthing API. The reconciler validates identifiers and touches only reserved objects.

## Forward authentication

- Client-provided `Remote-*` and `X-Authentik-*` headers are removed.
- Authentik login and outpost callback paths bypass forward-auth recursion.
- Backend listeners remain loopback/Unix-socket scoped where practical. Loopback listeners without a login admit only the service users that need them.
- The Authentik session cookies never reach an application.
- Caddy route authorization and upstream application authorization remain independent layers.

## Managed Services V2 authorization

Managed Services V2 compiles desired state from the files in `/var/lib/nas-control/services/` into native systemd, Caddy, Authentik capability objects, and firewall policy. Caddy + Authentik enforce request-time capability checks; V2 only ensures the required `application.<service>.<capability>` objects exist and never assigns users to them.

Treat permission to edit these files as root on the appliance. V2 refuses the known ways to take over the host: storage in `/etc`, `/run`, `/dev`, the control plane or a directory above them, reserved units, `root` as a service identity, and host access in Quadlet, Compose and VM sources. A service can still run any image, use any capability its sandbox grants, and read all storage attached to it.

## Deployment safety

`nas-update` retains:

- sanitized Git environment;
- clean-tree and upstream fast-forward checks;
- signature verification of fetched revisions, when `nas.update.allowedSigners` names the keys;
- a build of exactly the verified commit, and activation of exactly the built system;
- a journal of the steps, so that an interrupted update is found at the next start;
- release-manifest verification for packaged trees;
- local tests and Nix build validation;
- protected-service readiness checks, including every unit Managed Services V2 committed to start;
- an independent management reachability probe (`nas.update.externalProbeCommand`) before a generation persists;
- Nix-generation rollback.

It intentionally does not enforce repository ownership, writable-parent, or repository-path symlink policy.

## Backup sensitivity

Restic contains highly sensitive recovery material, including the KeePass database, identity state, configuration, and private service keys. Protect the repository password separately and restrict repository access.

A Restic repository on the same data pool is not an independent disaster backup. Replication (Syncoid on ZFS or `btrfs send`/`receive` on Btrfs) must target another pool or host to protect against whole-pool loss, and replication credentials should be restricted to the required datasets/subvolumes and receive operations.

## Locked-state recovery boundary

While the protected stack is locked, no browser management endpoint is exposed. After setup, Caddy serves only Authentik sign-in paths plus the `/unlock/` page and `/unlock/api/*`. Only `/unlock/` and its API sit behind forward-auth and require `nas_admin` membership; Authentik sign-in itself is the authentication endpoint. Authentik runs on a per-boot signing key, answers only on the paths a sign-in needs, and redirects its user and admin interfaces and the rest of its API to `/unlock/`. Cockpit, CopyParty, and managed applications remain unavailable until `nas-secrets activate` succeeds.

`nas-secrets activate` reads the KeePass password from standard input and never stores it in a URL, argument, environment variable, Nix store path, browser storage, or disk file. The browser path reaches it through `nas-unlock-api`, a root Unix socket that only Caddy can connect to. It accepts one password as the raw body of a same-origin request, runs one attempt at a time with exponential backoff, and logs the Authentik user. Cockpit does not collect the KeePass password.

The console, SSH with a provisioned recovery key, and hardware KVM remain the recovery path and do not depend on Caddy or Authentik. Authentik `nas_admin` membership does not create a host account. A compromised identity database lets an attacker attempt browser unlock, but the KeePass password (with a setup-enforced strength floor) is still required, and no shell authority follows. See [ADR-0001](docs/development/adr-0001-authentik-only-browser-access.md) and [Locked-state unlock](docs/src/locked-unlock.md).
