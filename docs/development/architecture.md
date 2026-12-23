# Architecture overview

NixOS NAS is designed as a single-host appliance with explicit authorities rather than a collection of overlapping management layers. NixOS installs and constrains services; upstream applications remain authoritative for their own mutable data; the NAS control plane coordinates only the operations that cross those boundaries.

## Control-plane shape

```text
                    local administrator
                           |
              console / SSH / CLI
                           |
                    nas-cockpit-api
                           |
        +------------------+------------------+
        |                  |                  |
      setup        Managed Services        state/
   orchestration         V2                update
        |                  |                  |
        +------------ systemd / NixOS --------+

users ---> Authentik ---> Caddy authorization ---> application UIs
                    \                         \
                     \                         +--> CopyParty / Syncthing /
                      +--> capability policy        Vaultwarden / Grafana

KeePassXC ---> nas-secrets ---> /run/nas-secrets ---> protected services

Telegraf ---> VictoriaMetrics ---> vmalert ---> Alertmanager ---> alertmanager-ntfy ---> ntfy
```

The arrows describe authority or controlled data flow, not unrestricted write access.

The browser is the primary operator interface and a thin client of the installed
CLI commands. Commands own authorization, input validation, locks, planning,
execution, rollback and status interpretation. Browser validation and disabled
controls are presentation aids only. A direct CLI invocation must enforce the
same constraints as a browser request. Test policy and failure handling at that
command boundary; use browser tests for transport, interaction and rendering.

The overview renders one CLI snapshot. It does not query systemd separately or
reinterpret process activity as application health. A running process has unknown
application health until an appropriate health observation establishes it. Failed
probes remain unavailable rather than becoming empty successful results.

## Sources of truth

| Concern | Authority |
|---|---|
| Installed packages, listeners, units, sandboxes, declarative defaults | NixOS |
| Human users, credentials, MFA, groups, application access | Authentik |
| File volumes, paths, ACLs, quotas, share links, WebDAV policy | CopyParty |
| Machine secrets and encrypted-storage keys | KeePassXC |
| Application desired state | V2 `/var/lib/nas-control/services/`, one YAML file per application (mutable, seed-once from Nix, one revision for all files) |
| Application runtime topology | V2 effective-state compiler + native systemd/Podman/Caddy/Authentik/firewalld projections (finite, no daemon) |
| ZFS pool/dataset state | ZFS, with Sanoid/Syncoid for snapshot/replication policy |
| Appliance-state bundles | `nas-state` registry and signed manifests |
| Metrics | Telegraf + VictoriaMetrics |
| Alert rule evaluation/routing | vmalert + Alertmanager |

A new feature should extend an existing authority whenever possible. It should not create a second user database, share database, secret store, feature-state file, or authorization policy simply because that representation is convenient locally.

## KeePass runtime

The Go `nas-unlock-api` checks Unix peer credentials and browser authorization before accepting an unlock body. It feeds one password line into `nas-secrets activate-stdin`. The activation command stages a private runtime tree, swaps it into place, and validates the protected stack before committing. The first-start worker creates and verifies the KDBX file, checks the password strength and keeps the journal verifier in its own process, with the same Go package that `nas-keepass-setup` offers on the command line.

Root activation uses Linux descriptor-relative operations for staging, swapping, and removing transaction trees. It pins parent directories before inspecting or changing their entries. The console path retains the pre-authorized sudo backend when the process runs as the local administrator. Both paths reject an occupied swap destination. The same operation coordinator serializes setup and activation. On browser unlock timeout it forwards SIGTERM and keeps its lock until activation finishes rollback. Forced termination after the grace period cleans up the activation process group.

## Authentication and authorization

Authentik authenticates users and owns group membership. Caddy removes client-supplied identity headers, performs forward authentication, and applies generated capability checks at the edge. Applications keep their own native authorization where applicable. Browser visibility is convenience only; server-side policy is the security boundary.

Capability definitions come from V2 `application.<service>.<capability>` objects (generated in the native Authentik blueprint, never assigned by V2) and fail closed when a protected route references an unknown capability. Caddy strips forged `Remote-*` / `X-Authentik-*` headers, forward-authenticates to Authentik, then checks `X-Authentik-Groups` for `nas_admin` or `application.<service>.<capability>`. The appliance's own pages (Cockpit, metrics, alerts) admit only `nas_admin`; they are defined in `modules/nas/internal/appliance-pages.nix`, not in V2.

## Locked boot and secrets

The machine can boot before KeePassXC is unlocked. Local console, SSH with a provisioned recovery key, or hardware KVM form the recovery plane; browser management is unavailable while locked. Before setup completes, Caddy serves the Authentik-gated first-start wizard.

After setup, a locked boot runs Authentik in two stages:

1. **Locked.** `nas-bootstrap-runtime-select` writes a fresh `AUTHENTIK_SECRET_KEY` to `/run/nas-authentik/environment`. The proxy outpost starts from the boot-side outpost token. Caddy serves only Authentik sign-in plus `/unlock/` (a static page) and `/unlock/api/*` (`nas-unlock-api`), and both require forward-auth and `nas_admin`.
2. **Unlocked.** `nas-unlock-api` passes the password to `nas-secrets activate-stdin`. Activation stages the KeePass tree, links `/run/nas-authentik/unlocked-environment` to its Authentik environment (read after the boot file), then `try-restart`s Authentik so that the KeePass key takes effect. The link is created only after setup; during first start the regenerated boot environment stays authoritative. It starts the protected target. The Caddy selector then loads the managed configuration. Pre-unlock sessions stop validating when the key changes.

A rolled-back activation stops the protected target, and with it Authentik. `nas-unlock-api` then restarts the locked identity units so that browser unlock stays available.

`nas-secrets` reads the KDBX password from standard input, stages only required runtime material under `/run/nas-secrets`, validates storage/secrets, and then starts the protected target.

No long-running service should need broad read access to the whole secret tree when an exact credential or read-only path is sufficient.

The unlock control plane is system-partition state: KeePassXC, Authentik, and
PostgreSQL live under `/var/lib/nas-control-plane`. First start may discard and
regenerate the temporary identity databases in that same location, but never
moves them to ZFS. Permanent Linux homes and user/application data are ZFS-backed.

## Mutable state and recovery

Mutable application state remains with the owning service. `nas-state` exports a versioned, signed bundle according to the state-authority registry, quiesces writers where required, validates/diffs before restore, and retains rollback material. This is coordinated recovery, not a substitute for native application consistency mechanisms.

ZFS snapshots/replication and Restic cover different failure domains; neither should be described as universally replacing the other.

## Privilege boundaries

Most long-running helpers should be unprivileged and hardened with systemd. Root is reserved for operations that actually require storage, ownership, service-control, Nix activation, or similar host authority. See [privileged-service audit](root-service-audit.md).

## Observability

Telegraf is the single host collector and writes directly to single-node VictoriaMetrics. Grafana is optional. vmalert evaluates rules against VictoriaMetrics. Alertmanager owns grouping, deduplication, inhibition, and retries; alertmanager-ntfy bridges notifications to ntfy using systemd credentials rendered from activated secrets.

The design does not require a Prometheus server, Loki, or a service mesh.

## Where to make changes

Use [code-map.md](code-map.md) for concrete files and [invariants.md](invariants.md) for rules that must survive refactoring.
