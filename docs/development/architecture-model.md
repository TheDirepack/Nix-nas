# Nix-NAS as-built architectural model

**Code baseline:** [`99143764cf65dc72121f81db666bb14649030057`](https://github.com/TheDirepack/Nix-nas/tree/99143764cf65dc72121f81db666bb14649030057), `VERSION=0.1.26`, 2026-12-19. This is a static model recovered from executable source, module definitions, schemas, frontend code and CI configuration; existing architecture/design documentation was not used as evidence. It describes the implementation at this revision, not a proposed architecture or a running host's evaluated configuration.

**State-machine atlas:** [source-linked graphs](state-machine-model.md) and [machine-readable transition model](state-machine-model.json) distinguish explicit states/typestate, implicit workflows, and derived status classifiers.

**Additional architecture views:** [Gobra verification coverage](gobra-verification-graph.md), [implementation languages](implementation-language-graph.md), [security boundaries](security-boundary-graph.md).

## 1. System context and execution boundaries

Nix-NAS is a NixOS appliance, not a monolithic NAS server. Nix supplies the platform, built-in native services, trusted launchers and service defaults. The Go control plane compiles mutable desired state into native configuration and coordinates privileged workflows. Caddy, Authentik, systemd, ZFS and individual services enforce or execute that configuration. The web frontends are clients, not independent configuration authorities.

```mermaid
flowchart TB
    admin["Administrator"]
    user["NAS users and clients"]
    operator["Local administrator / recovery console"]
    source["Nix flake, local.nix, hardware config"]
    subgraph host["NixOS host"]
        ingress["Caddy HTTPS ingress"]
        idp["Authentik / outpost"]
        db[("Boot-side PostgreSQL")]
        setup["Setup wizard + setup API"]
        unlock["Unlock page + unlock API"]
        ui["Cockpit + NAS React UI"]
        tools["Privileged Nix-wrapped commands"]
        control["nas-v2 compiler / reconciliation"]
        desired[("ZFS-backed services.yaml")]
        native["systemd / Quadlet / Podman / libvirt"]
        net["NetworkManager / nmstate / firewalld"]
        apps["Native services and managed workloads"]
        storage[("ZFS datasets / shares / app state")]
        secrets[("Boot-side KeePass database")]
        generated[("Runtime generation /run/nas-control")]
    end
    source -->|"Nix evaluation and activation"| tools
    source --> native
    admin --> ingress
    user --> ingress
    user -->|"native protocol, admitted by firewall"| net
    operator --> tools
    ingress -->|"forward auth"| idp
    idp --> db
    ingress -->|"bootstrap"| setup
    ingress -->|"locked"| unlock
    ingress -->|"normal"| ui
    ingress -->|"authorized route or upstream auth"| apps
    setup --> tools
    unlock --> tools
    ui -->|"Cockpit superuser spawn"| tools
    tools -->|"desired edits"| desired
    tools -->|"read / activate"| secrets
    desired --> control
    control --> generated
    generated --> ingress
    generated --> native
    generated --> net
    native --> apps
    net --> apps
    apps --> storage
    tools -->|"storage / recovery"| storage
```

The browser normally sees one Caddy HTTPS origin (configured public host); the schema also supports managed hostname exposures. Direct protocol listeners are a distinct network/firewall path, not HTTP forward-auth. The bootstrap identity and secret stores are on the boot filesystem so initial setup and authentication do not require an unlocked data pool.

Evidence: [flake.nix](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/flake.nix), [base.nix](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/internal/base.nix), [application-services.nix](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/application-services.nix), [reverse-proxy.nix](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/reverse-proxy.nix), [managed-services.nix](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/managed-services.nix), [schema](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/schemas/managed-services-v3.schema.json).

## 2. Composition and source boundaries

```mermaid
flowchart TD
    F["flake.nix outputs"]
    P["nixosModules.default + CopyParty overlay"]
    L["local.nix + hardware-configuration.nix"]
    C["nixosConfigurations.nas"]
    M["modules/nas/default.nix"]
    O["options/*.nix: nas.*"]
    N["config/*.nix: native host + services"]
    I["internal/default.nix: collision-checked helper composition"]
    S["managed-services-seed-v2.nix"]
    G["Go packages and pinned wrappers"]
    W["Frontend build outputs"]
    F --> P --> M
    F --> C
    L --> C
    P --> C
    L -->|"profiles + overrides"| M
    M --> O
    M --> N
    M --> I
    I --> G
    I --> W
    N --> S
    N -->|"systemd unit, env, policy wiring"| G
    N -->|"native service configuration"| H["Evaluated NixOS generation"]
    G --> H
    W --> H
    S -->|"conditional one-time population"| D["services.yaml"]
```

- `flake.nix`: exports reusable core/default modules and profiles, appliance/reference/QEMU configurations, test VMs and package closures. Current appliance system is `x86_64-linux`.
- `local.nix`: imports core-storage, identity-sharing and observability; sets concrete host, ZFS and feature defaults. `installationReady=false` in the checked-in local example. This is not proof a deployed host has that state.
- `modules/nas/default.nix`: imports eight option modules and the configuration modules. Internal helpers are supplied as `nasInternal`. `internal/default.nix` merges base, Caddy, V2, secret, ZFS, power, maintenance, account, documentation and share/firewall helper exports, rejecting name collisions.
- `internal/secret-tools.nix` builds Go binaries with the pinned toolchain, injects an installed-schema digest into `nas-v2`, and provides `nas-managed-services-control` and `nas-managed-session` wrappers. `internal/account-tools.nix` pins setup, identity, state and Cockpit paths/configuration.
- Application-specific service names, default routes, dependencies and backup definitions belong in native service definitions and seed modules, not in the generic compiler. Seed lifecycle records whether authority already existed; it must not treat evaluated Nix defaults as ongoing mutable service policy.

Evidence: [module imports](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/default.nix), [helper composition](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/internal/default.nix), [local configuration](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/local.nix), [profiles](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/profiles), [Go build/wrappers](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/internal/secret-tools.nix), [account wrappers](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/internal/account-tools.nix), [seed](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/managed-services-seed-v2.nix), [seed lifecycle](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/managed-services-lifecycle.nix), [boundary checker](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/scripts/check-architecture-boundary.py).

## 3. Authority and persistence

| Authority / artifact | Location or implementation | Classification and consumer |
| --- | --- | --- |
| Host capabilities, packages, static native units | `flake.nix`, `local.nix`, `modules/nas`; installed NixOS generation | Declarative host configuration; NixOS activation owns deployment. |
| Managed workloads, modes, dependencies, routes, listeners, policies | `/var/lib/nas-control/services.yaml` → `${nas.zfsRoot}/nas-control/services.yaml` | Mutable desired authority. Edited by validated control/editor or operator, watched and compiled by reconciliation. Schema is V3 while the implementation is named V2. |
| Desired revision history | `${nas.zfsRoot}/nas-control/config-history.git` | Durable history and applied/previous-applied markers; used by guarded rollback, not a separate desired authority. |
| Runtime generation | `/run/nas-control/generations/*`, selected by `/run/nas-control/current` | Derived immutable projection: effective/plan JSON, Caddy/systemd/firewall files, portal and backup inventory. Compatibility paths refer to selected generation. |
| Observed native state | `/run/nas-control/systemd-reconciled.json`, systemd status | Reconciliation bookkeeping and observations, not desired state. |
| Identity accounts and groups | Authentik + PostgreSQL on boot-side control plane | Native identity authority; account management uses Authentik API and grants/memberships, with separate blueprint projection for managed service applications. |
| Secrets | `nas.secrets.keepassDatabase` (default local: `/var/lib/nas-control-plane/nas-secrets/NAS.kdbx`) | Persistent credential store; `/run/nas-secret-runtime/live` is staged runtime material, `/run/nas-secrets` is its compatibility symlink. |
| First-start progress | `/var/lib/nas-setup/first-run-journal.json`, `/var/lib/nas-first-start/status.json`, `/var/lib/nas-setup/state.json` | Durable operation progress/status; final state marker determines post-setup mode. Job secrets are staged privately for the detached worker, not part of service YAML. |
| User/application data | Configured ZFS root; shares, CopyParty, Syncthing, Vaultwarden, VM/app directories | Data-plane state; native applications and storage tools own content. |
| State bundles | `nas-state` and Nix-provided authority registry | Export/validate/diff/restore selected control authorities; distinct from application-data backup. |
| Backup | Native dumps, projected inventory, restic, ZFS snapshots/replication | Recovery of data/native application state, not a replacement for desired-state revision rollback. |
| Operation coordination | `/run/nas-operations`, operation journal files, `/run/lock/nas-secrets.lock`, desired authority lock | Admission, serialization and progress; separate locks for different transactions. |

Evidence: [base paths](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/internal/base.nix), [desired generation wiring](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/managed-services.nix), [history](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/history.go), [generation](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/generation.go), [state registry](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/internal/account-tools.nix), [runtime links](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/system.nix), [secret config](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/internal/secret-tools.nix), [setup final state](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go), [backup jobs](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/storage-monitoring.nix).

## 4. Managed services compiler and deployment transaction

```mermaid
flowchart TB
    edit["Cockpit schema editor / YAML / CLI"]
    ctl["nas-managed-services-control -> nas-v2 control"]
    desired[("services.yaml")]
    dirty["systemd.path -> dirty service -> reconcile.pending"]
    platform["Nix base capabilities + platform-probe"]
    pre["reconcile preStart: history bootstrap; budget; arm rollback guard"]
    lock["nas-v2 apply: authority lock; read desired snapshot"]
    compile["v2spec parse / schema compile / resolve accelerators / plan"]
    hist[("Git desired revision record")]
    stage["v2apply: stage and validate projection bundle"]
    gen["generation publication: recheck desired digest; select current"]
    post["reconcile postStart"]
    nm["nmstate reconcile, if enabled"]
    fw["firewalld reconcile, if enabled"]
    sd["systemd reconcile: units / Quadlet / workload lifecycle"]
    ca["Caddy native reload, when active"]
    done["mark-applied; ack pending; cancel guard"]
    fail["OnFailure or deadline guard"]
    rollback["history restore-applied, unless newer edit; rerun"]
    auth["Separate Authentik blueprint reconciliation"]
    observed["Cockpit status: effective + systemctl"]
    edit --> ctl --> desired
    ctl -->|"start reconcile"| pre
    desired --> dirty --> pre
    platform --> compile
    pre --> lock
    desired --> lock
    lock --> compile --> hist --> stage --> gen --> post
    post --> nm --> fw --> sd --> ca --> done
    pre -.->|"failure / timeout"| fail
    stage -.->|"failure"| fail
    post -.->|"failure"| fail
    fail --> rollback --> pre
    gen -->|"current pointer watch"| auth
    gen --> observed
    sd --> observed
    done -.->|"newer desired edit keeps pending"| dirty
```

The production entrypoint is a finite systemd oneshot, not a continuously running custom scheduler. `nas-managed-services-reconcile.service` requires mounted ZFS and the secret-ready marker. The desired file watcher is overridden by a level-triggered pending marker so a write during an active reconciliation is not lost. The direct control command also starts the same reconcile unit.

1. `nas-v2 control` / `editor` validate edits and revisions. Browser mutations use `cockpit.spawn` with `superuser: "require"`; document replacement carries the expected SHA-256 revision. Control waits on the reconcile unit; status additionally observes native systemd units.
2. Transaction preStart initializes history, computes a budget from desired/current state and arms a rollback guard. The platform probe produces the runtime inventory.
3. `managedApply.run` locks the authority, reads a single snapshot and checks its digest against the budget. `v2spec.Parse` and `Schema.Compile` validate/normalize the V3 document; capability inventory and accelerator resolution constrain effective state. `v2spec.Plan` derives the plan.
4. Production history records the exact desired snapshot. The compiler prepares app directories and projects Caddy, portal, systemd/Quadlet/VM-related files, firewall and backup resources; native validators are invoked as part of projection. `v2apply.Run` stages and verifies the file bundle within explicit roots. `publishChecked` verifies the authority still matches before atomically selecting a sealed generation; pruning is best-effort.
5. Nix systemd postStart runs native networking and firewall adapters when enabled, systemd reconciliation, then Caddy reload if already running. It marks the compiled revision applied (not an arbitrary later HEAD), acknowledges pending only for the matching authority, and disarms the guard.
6. Native systemd reconciliation has its own snapshot/restore path. The outer rollback on failure or deadline attempts to restore last-applied desired state and rerun, but does not overwrite a newer edit. Generation publication and successful native application are **different milestones**. Authentik blueprint import is another finite job driven by publication; `mark-applied` in postStart is not proof its import has completed.

Evidence: [frontend API](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/cockpit/src/api.js), [control.go](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/control.go), [editor.go](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/editor.go), [compile.go](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/compile.go), [apply.go](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/apply.go), [v2apply bundle](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/v2apply/bundle.go), [generation.go](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/generation.go), [guard.go](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/guard.go), [systemd reconcile](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/systemd_reconcile.go), [transaction wiring](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/managed-services-transactions.nix), [generation watch](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/managed-services-generations.nix).

### Workload / policy model

The installed schema defines these independent dimensions (not an implicit app-specific registry):

- Workload: `daemon`, `job`, `session`; activation `persistent` or `on-demand`; idle timeout and schedules.
- Runtime type: `systemd`, `exec`, `python`, `quadlet`, `compose`, `vm`, `oci`. Runtime support is further constrained by compiler semantics and platform capabilities, not merely existence in the schema.
- Dependencies: `started`, `ready`, `completed`. Runtime descriptors, generated readiness gates, owner units, timers and attachments express lifecycle.
- Service modes exposed in the editor: `off`, `always`, `on-demand`. `managed=false` represents platform units whose lifecycle is not freely owned by the compiler.
- Exposure: HTTP(S)/Unix HTTP route targets, path/hostname exposure, public/identity/upstream authorization; TCP/UDP native listeners. Storage resources, credential references, non-secret managed files, network profiles and resource/sandbox policy are separate inputs.

Projection implementation: [v2spec](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/v2spec), [v2service](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/v2service), [v2policy](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/v2policy), [systemd projection](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/systemd_projection.go), [workload units](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/systemd_workloads.go), [activation](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/activation.go), [readiness](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/readiness.go), [session](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/session.go), [Quadlet](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/quadlet_projection.go), [Compose](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/compose_projection.go), [VM](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/libvirt_projection.go), [network](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/network_projection.go), [firewall](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/firewall.go), [storage inventory](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/backup_projection.go).

## 5. Boot, first-start, unlock and request routing

```mermaid
stateDiagram-v2
    [*] --> ModeSelection
    ModeSelection --> SetupBootstrap: setup state absent
    ModeSelection --> Locked: completed setup and no ready marker
    ModeSelection --> BootstrapValidation: setup complete and secrets ready
    SetupBootstrap --> Provisioning: approved setup request
    Provisioning --> SetupBootstrap: failure / reconcile / retry
    Provisioning --> BootstrapValidation: final state published and secrets ready
    Locked --> BootstrapValidation: admin unlock activates secrets
    BootstrapValidation --> Full: reconcile succeeds and generation current and valid
    BootstrapValidation --> SetupBootstrap: full config not accepted
    Full --> Locked: runtime readiness removed
    Full --> ModeSelection: reboot / mode reevaluation
```

Here `SetupBootstrap` means Caddy's restricted bootstrap configuration, not necessarily an unconfigured appliance. `caddy-bootstrap.nix` selects locked when completed setup has no ready marker; otherwise it loads bootstrap first, then switches to full only with complete setup, ready secrets, successful reconciliation and validated current configuration. The selector checks plan revision equals Git HEAD and refs/nas/applied and that the Git blob matches the current desired file. Its path unit monitors setup/secret readiness. Failed validation or reload can retain/select bootstrap or stop Caddy rather than expose stale full routes.

**First-start:** Setup React UI → Caddy → `nas-setup-api.service` (`nas-cockpit-api serve`, Caddy-group Unix socket) → plan/review and bounded request → detached `nas-first-start-<job>.service` via systemd-run → `nas-setup`. Setup API checks peer identity, admission and job authority; job polling and reboot use server-issued header capabilities, because the initial Authentik session can become invalid during first-start. The worker has a different host-access profile from the API. Source: [setup HTTP routes](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/cockpitapi/server.go), [first-start launcher](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/cockpitapi/firststart.go), [worker drop-in](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/first-start-worker.nix).

The actual typed phase chain in `firstRun.execute` is:

```mermaid
flowchart LR
    db["Database"] --> sec["Secrets"] --> disk["Storage"] --> mount["Storage runtime"]
    mount --> admin["Local administrator"] --> iddb["Identity databases"] --> authority["Authority"]
    authority --> activate["Activate services"] --> bootstrap["Identity bootstrap"] --> token["Runtime token"]
    token --> accounts["Accounts"] --> retire["Retire setup app and bootstrap; Linux retirement"]
    retire --> shares["Shares + Syncthing"] --> policy["Service policy"]
    policy --> verify["Verification + preflight"] --> final["Publish state.json"]
```

Every stage returns an error before progressing; the journal/reconcile paths handle interruption. The schema and storage plan are checked separately from actual block-device provisioning. Source: [firstrun.go](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go), [plan.go](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/plan.go), [journal.go](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/journal.go), [storage.go](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/storage.go), [nas-setup-storage](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-setup-storage/main.go).

**Unlock:** Locked Caddy routes admit an Authentik-authenticated administrator to `/unlock/` and `/unlock/api/*`. The API is a root Unix listener with peer admission and throttling; it passes a bounded KeePass password to the secrets activator on stdin. `nassecrets.App.activate` takes the secret lock, opens KeePass, stages private material, uses `txn` to swap runtime secrets, starts required services/ verifies readiness, then commits or aborts. Cryptographic dataset operations are separate `nas-zfs` commands; the protected target and ZFS mount guard gate managed reconciliation. Source: [unlock API](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-unlock-api/main.go), [unlock package](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/unlockapi), [secret activation](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassecrets/activate.go), [txn](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/txn), [ZFS lifecycle](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-zfs/lifecycle.go), [Caddy mode selection](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/caddy-bootstrap.nix).

**Normal request:**

```mermaid
sequenceDiagram
    participant U as Browser
    participant C as Caddy
    participant A as Authentik outpost
    participant S as systemd activation socket
    participant B as Backend
    U->>C: HTTPS route
    alt identity-protected
        C->>A: forward auth
        A-->>C: authenticated identity / group decision
        C->>C: evaluate route capability, sanitize identity headers
    else public or upstream
        C->>C: route-specific admission policy
    end
    alt denied
        C-->>U: deny or redirect to authentication
    else admitted
        alt on-demand route
            C->>S: request over generated Unix socket
            S->>B: start owner and wait for configured readiness
            B-->>C: response via socket proxy
        else direct route
            C->>B: reverse proxy
            B-->>C: response
        end
        C-->>U: response
    end
```

Upstream-native auth routes are rejected for on-demand socket activation because native upstream authentication would happen after waking the workload. For identity routes, Caddy discards client-controlled identity headers and derives trusted headers from forward auth. Cockpit is special: Caddy/outpost group admission protects a shared local privileged Cockpit session behind a restricted Unix socket, not a per-user Unix login. Its `nas-cockpit-api` CLI additionally checks root and an allow-listed command/payload. Direct recovery is separately configurable. Source: [Caddy renderer](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/caddy.go), [activation renderer](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/activation.go), [identity header registry](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/services/nas_policy/identity-headers.json), [application-services.nix](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/application-services.nix), [Cockpit dispatcher](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-cockpit-api/main.go).

## 6. Identity, storage, and operational workflows

```mermaid
flowchart TD
    A["Authentik/PostgreSQL"]
    B["nas-identity-sync"]
    C["identityplan + identityrule"]
    D["CopyParty/share config and Syncthing native API"]
    E["Selected effective generation"]
    F["nas-v2 authentik-blueprint"]
    G["Native Authentik importer (Python adapter)"]
    H["Managed applications / providers / groups"]
    I["nas-operation-run / oplock"]
    J["nas-setup"]
    K["nas-state"]
    L["nas-secrets"]
    M["update-nas.sh"]
    N["nas-zfs"]
    O["native dumps / restic / ZFS recovery"]
    P["ZFS / application data"]
    Q["Selected control authorities (including services.yaml)"]
    A -->|"identity reads"| B
    B --> C -->|"approved mutation"| A
    C -->|"derived identity-backed config"| D
    E --> F --> G --> H --> A
    I --> J
    I --> K
    I --> L
    I --> M
    I --> N
    J -->|"CLI orchestration"| B
    J --> L
    J --> N
    K -->|"export / restore"| Q
    Q -->|"desired spec via compiler"| E
    N --> P
    P --> O
```

- Identity account planning/approval and application publication are different flows. `identity.AuthentikClient` separates read queries from mutations requiring an approved target; the Go identity packages model account and Syncthing reconciliation. Separately, `nas-managed-services-authentik-reconcile` reads the selected generation and renders a blueprint, publishes it as Authentik, runs the native `ak shell` checked Python importer, persists the object manifest, and retries convergence if the generation changes. This is not the old managed-service REST CRUD path.
- `nas-operation-run` / `oplock` coordinate appliance mutation classes: appliance, first-start, identity, network, runtime, secrets, state, storage, update. The lock/token layer is I/O; `oplockrule` holds pure normalization/admission logic. Nested operations must be covered by the held class set. This does not replace the desired-authority or secret-staging locks.
- `nas-state` handles signed control-state bundles: the registry includes managed services and CopyParty config, plus NetworkManager and optional scheduler files. Restore has its own rollback/journal and restarts native consumers. It does not treat the Authentik database, Vaultwarden database or user shares as control bundle files.
- `nas-zfs` + Nix ZFS wrappers manage encrypted creation, key loading, lock/unlock and recovery-key export. ZFS guard checks mounted storage before protected application operations. Native dumps (Authentik PostgreSQL, CopyParty SQLite, Vaultwarden SQLite) are backup jobs, and restic resources are projected from service data declarations.
- `scripts/update-nas.sh` coordinates revision validation, Nix build/test/switch, state snapshots, readiness and rollback. A normal persistent deployment requires an independent external management probe unless explicitly overridden for recovery. This is a separate transaction from `nas-v2 apply`.

Evidence: [identity client](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identity/client.go), [identity commands](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-identity-sync/main.go), [identity plan](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identityplan), [blueprint adapter](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/managed-services-authentik-blueprint.nix), [native importer](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/scripts/authentik-apply-blueprint.py), [operation runner](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-operation-run/main.go), [operation lock](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/oplock/oplock.go), [rules](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/oplockrule/oplockrule.go), [state CLI](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nasstate/cli.go), [state registry](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/internal/account-tools.nix), [ZFS tools](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/internal/zfs-tools.nix), [backup](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/storage-monitoring.nix), [update](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/scripts/update-nas.sh).

## 7. Executable and package boundaries

Cross-package imports describe code coupling; subprocess, Unix socket, HTTP, filesystem and systemd edges above describe runtime coupling. The distinction is important: `nas-setup` does not have Go imports of each command it invokes; Nix wrappers and process invocation connect them at runtime.

| Command | Primary responsibility / implementation |
| --- | --- |
| `nas-v2` | Service validation, editor/control, apply, lifecycle, projection, history, guard and native adapters; `go/cmd/nas-v2` plus `v2spec/v2apply/v2request/v2policy/v2service`. |
| `nas-cockpit-api` | Privileged dispatcher, setup HTTP server, first-start job orchestration, operational status; `internal/cockpitapi`. |
| `nas-setup` | Setup plan, first-run phase chain, account/bootstrap orchestration; `internal/nassetup`. |
| `nas-setup-storage` | Approved device/storage provisioning. |
| `nas-keepass-setup` | KeePass setup, password/verification operations; `internal/setupkp`. |
| `nas-secrets` | KeePass operations and transactional activation; `internal/nassecrets`, `internal/txn`. |
| `nas-unlock-api` | Local authenticated unlock socket; `internal/unlockapi`. |
| `nas-zfs` | ZFS encrypted dataset/lifecycle and recovery-key commands. |
| `nas-identity-sync` | Authentik bootstrap, account planning/apply/retirement, token verification and Syncthing reconciliation; `internal/identity`. |
| `nas-state` | State bundle validation/export/diff/restore and rollback maintenance; `internal/nasstate`. |
| `nas-operation-run` | Admission/coordination for privileged operations; `internal/oplock`, `internal/oplockrule`. |
| `nas-doctor` | Read-only diagnosis/health and state checks; `internal/nasdoctor`. |
| `nas-backup-status` | Backup status; `internal/backupstatus`. |
| `nas-alertmanager-ntfy-config` | Generates the alert delivery configuration using secret inputs. |

Evidence: [all command packages](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd), [internal packages](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal), [Go module](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/go.mod), [Nix command wrappers](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/internal/account-tools.nix), [secret and V2 packaging](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/internal/secret-tools.nix).

### Code-derived inventory

[architecture-model.json](architecture-model.json) is the structured companion model at the same source revision. Use it rather than maintaining a parallel handwritten import or unit graph:

- **Go packages:** 14 command and 41 internal package directories, 228 normal non-test source files, 155 direct internal import edges. Each edge carries the actual import sites. No cycle in the extracted graph; commented Gobra-only imports, tests, alternate nasblackbox policy and verification stubs do not count.
- **Gobra:** 35 package-local opt-in configurations (inventory, not proof-success evidence).
- **Nix systemd declarations:** 78 named unit attributes (including upstream amendments, a disabled socket, a template and a dash-prefix drop-in), 328 dependency, condition, activation and related assignments. Each retains the source line, expression, definition context and candidate unit references. These are source declarations, **not** a merged systemd graph.
- **Seed:** 34 possible Nix-seeded services, 23 explicit desired-state dependency relationships, five platform-owned services. The model records the feature guards and default workload policy from the seed/helper code.
- **Generated workload units:** 13 naming/projection patterns, with exact source anchors.
- **Runtime commands:** 34 distinct selected subprocess/IPC/admission relationships; explicitly separates actual process invocations from imports. This is not an exhaustive function-level call graph.

The JSON is a single source-revision snapshot, not an automatically updated runtime inventory. It uses repository-relative paths and 1-based lines; line anchors and counts must be regenerated when the baseline changes. Go imports were extracted from import statements; Nix relationships were extracted from explicit unit attributes and the two grouped service sets, retaining original expressions and the containing declaration. Literal references in three named list aliases are expanded as **candidates** only. Seed records are recovered from the seed's four service groups with helper definitions and conditional branches. Generated patterns and process edges were manually traced against their anchored executable statements.

## 8. Native systemd and managed workload topology

Nix definition scope is not the same as runtime ownership. A unit with a NixOS implementation can be managed by `services.yaml`; a unit mentioned by the compiler can be platform-owned. The latter must not receive arbitrary managed-service start/stop policy.

### Boot substrate and dynamic attachments

```mermaid
flowchart TB
    ready["Secret activation"]
    protected["nas-protected-services.target"]
    zfs["ZFS unlock (if encrypted)"]
    mount["nas-zfs-mount-guard.service"]
    pg["postgresql.service"]
    migration["authentik-migrate.service"]
    id["authentik.service + worker"]
    caddy["caddy.service"]
    reconcile["nas-managed-services-reconcile.service"]
    generated["Selected generation manifest"]
    attach["Generated drop-in: 50-nas-v2.conf"]
    persistent["Selected persistent OCI / Quadlet owner + readiness"]
    watch["Reconcile pending path"]
    ready -->|"systemctl start"| protected
    protected -->|"conditional Requires"| zfs
    protected -->|"Requires"| mount
    protected -->|"Requires"| pg
    protected -->|"Requires"| migration
    protected -->|"Requires"| id
    protected -->|"Requires"| caddy
    zfs -->|"ordered before"| mount
    pg -->|"ordered before"| migration
    migration -->|"ordered before"| id
    protected -->|"Wants via wantedBy"| reconcile
    protected -->|"Wants via wantedBy"| watch
    reconcile --> generated
    generated --> attach
    protected -->|"Wants from drop-in"| persistent
    attach -->|"installed into target drop-in"| protected
    watch -->|"PathExists triggers"| reconcile
```

Ordering, requirement, installation and lifecycle edges are different. `After` does not pull a unit into a transaction; `PartOf` propagates stop/restart, rather than making the unit a required start dependency. `WantedBy` and `RequiredBy` are inversely oriented installation links. A condition can skip a unit; an assertion can fail it. The model preserves which property establishes each relationship.

The static protected target requires platform substrate from `protectedServiceUnits`: mount guard, PostgreSQL, Authentik migration/worker/server, Caddy, and optional encrypted ZFS unlock. It also wants network-online. Installation readiness can add the validation unit. At the **generated** layer, `recordLifecycle` and `projectSystemd` write `nas-protected-services.target.d/50-nas-v2.conf` with Wants for enabled managed persistent OCI/Quadlet owners and their readiness units. It is not an unconditional list of every seeded service. Caddy has the narrower `caddyBackendUnits` list (Authentik, worker, Cockpit SSO), plus reconciliation Wants and bootstrap/network condition wiring.

The compiler records `managed=false` for platform seeds. Base seed dependencies describe service IDs, not necessarily same-named systemd units: for example `virtualization` becomes `libvirtd.service`, `notifications` becomes `ntfy-sh.service`, `vmalert` becomes `vmalert-nas.service`. Application-specific route/policy defaults are data supplied by the seed; generated runtime behavior uses the resolved owner unit from the effective document.

Evidence: [base lists](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/internal/base.nix), [protected target](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/schedules.nix), [installation readiness](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/install-readiness.nix), [systemd service wiring](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/systemd-services.nix), [seed helpers](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/managed-services-helpers.nix), [owner derivation](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/v2spec/compile.go), [generated units and lifecycle](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/systemd_projection.go).

### Seed dependency view (selected application relationships)

```mermaid
flowchart TB
    guard["zfs-mount-guard (platform job)"]
    id["authentik (platform daemon)"]
    sync["identity-sync (managed job)"]
    cp["copyparty"]
    st["syncthing (optional)"]
    sts["syncthing-sync (optional job)"]
    vw["vaultwarden (optional)"]
    vmstore["vm-storage (optional job)"]
    virt["virtualization (optional platform)"]
    vmpool["vm-storage-pool (optional)"]
    metrics["victoriametrics (optional)"]
    tele["telegraf (optional)"]
    grafana["grafana (optional on-demand)"]
    alert["alertmanager (optional)"]
    vmalert["vmalert (optional)"]
    id -->|"started"| sync
    guard -->|"completed"| cp
    sync -->|"completed"| cp
    guard -->|"completed"| st
    sync -->|"completed"| st
    id -->|"started"| sts
    sync -->|"completed"| sts
    st -->|"started"| sts
    id -->|"started"| vw
    guard -->|"completed"| vmstore
    vmstore -->|"completed"| vmpool
    virt -->|"started"| vmpool
    metrics -->|"started"| tele
    metrics -->|"started"| grafana
    metrics -->|"started"| vmalert
    alert -->|"started"| vmalert
```

All 34 seed definitions currently resolve to native systemd runtime units. This is a seed-specific fact, not a limitation of the generic V3 runtime schema. Conditional services retain the exact feature guard in the JSON; the data-model graph does not pretend these are installed/enabled on every machine. Operations/backup jobs contribute the remaining explicit seed dependencies. See [seed aggregation](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/managed-services-seed-v2.nix).

### Projection-to-runtime rules

For each non-session service, the compiler chooses a native `runtime.unit` (systemd), a generated target (Compose), or a generated service owner. The systemd projector builds:

- The owner unit/dependencies, resolving dependency service IDs into owner units. A `ready` dependency additionally requires and orders after the generated readiness gate. A Compose consumer also orders after the dependency owner.
- Optional `nas-v2-ready-<service>.service`: requires, orders after and belongs to owner; readiness descriptor probes native state/endpoint.
- Optional on-demand activation socket and socket-proxy service per eligible route. Socket belongs to the protected target and is gated on secret readiness. Proxy requires owner/socket and optional readiness, and exits after idle. The owner has StopWhenUnneeded where projected for on-demand.
- Managed job timers `nas-v2-timer-<service>-<index>.timer` target the owner; job schedules do not mean the job constantly runs. Source watches, when projected, trigger the common reconciliation unit.
- OCI/Quadlet inputs, session targets/descriptors, and VM/Compose units through their respective projections. Session instances are transient units started explicitly rather than ordinary per-service persistent activation.
- A manifest of owned, start, stop, readiness and link sets, including fingerprints. `managed=false` keeps platform owner lifecycle out of the normal managed-owner set.

The native reconciliation transaction parses the selected manifest and previous state, validates readiness/links, determines stale topology and changes, snapshots observed state, stops removed/disabled units, installs/removes systemd and Quadlet links, reloads the daemon when needed, restarts changed owners, starts newly expected owners, and verifies configured readiness before committing `systemd-reconciled.json`. It separately queues expected-but-inactive units outside that committed transaction. **Apply success is not equivalent to all expected units being running**; post-commit recovery outcomes are status observations and do not drive apply rollback.

Evidence: [unit projector](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/systemd_projection.go), [workload/timer renderer](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/systemd_workloads.go), [activation](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/activation.go), [source watches](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/source_watch.go), [session](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/session.go), [session projection](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/session_projection.go), [native reconcile planning/commit](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/systemd_reconcile.go).

### Real cross-process authority paths

The structured model distinguishes Nix wrappers, direct Go subprocesses and systemd process invocation from package imports. In particular:

- Cockpit `api()` calls `nas-cockpit-api`, but its managed document/mode helpers directly spawn `nas-managed-services-control` with superuser escalation. The alternate dispatcher `SetManagedService` acquires the runtime operation lock before calling that same wrapper. Do not identify these two entry paths as the same operation-lock boundary: editor/authority locking is separate.
- Browser unlock passes passwords through the Unix API and child stdin, then coordinated `nas-secrets` activation. First-start instead uses a detached job and private worker inputs. In setup activation mode, `startSetupUnits` deliberately starts a subset of native identity services with ignore-dependencies for Authentik worker/server and Caddy; normal activation starts the protected target. An ordinary protected-target dependency graph cannot represent the first-start path by itself.
- `nas-setup` invokes `nas-secrets`, storage provisioning, identity sync and service control as separate processes. Its KeePass database verification uses the imported `setupkp` package, not necessarily the `nas-keepass-setup` executable. `nas-state` directly imports the operation coordinator and invokes systemctl for native consumer restoration, rather than always launching `nas-operation-run` externally.
- `nas-zfs` wrappers route configured mutating commands through the operation runner, but the first-start root transient storage worker and activation-owned unlock use explicit coordination exceptions. This is not a blanket claim that every root command holds the same lock.
- Source expressions for `onFailure` reference the conditional `failureAlert` list, which names a systemd template instance; it is not a distinct declared ordinary unit. `nas-first-start-` is a dash-prefix drop-in applied to transient workers, not an independently started service.

Evidence: [Cockpit frontend](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/cockpit/src/api.js), [action worker](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/cockpitapi/actions.go), [setup dispatch](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/cockpitapi/firststart.go), [secret start paths](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassecrets/activate.go), [setup execution](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go), [setup storage](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/storage.go), [state CLI](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nasstate/cli.go), [ZFS wrappers](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/internal/zfs-tools.nix), [prefix drop-in](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/first-start-worker.nix).

The JSON keeps lower-priority/default Nix assignments alongside override assignments, e.g. the effective-generation watcher changes from `effectivePath` to `/run/nas-control/current`, the desired watcher changes to `reconcile.pending`, and Authentik reconciliation's dependency set has a priority-90 override. A combined candidate list must **not** be used directly to compute a topological boot order.

## 9. Verification model and limits

```mermaid
flowchart TD
    repo["Source configuration + code"]
    gate["CI prerequisites"]
    static["Static code, shell, Nix"]
    unit["Unit / security / nonroot / Cockpit"]
    proof["Gobra sharded jobs + deliberate negative controls"]
    qualified["Qualification"]
    prepare["VM handoff / package preparation"]
    browser["Browser qualification"]
    integ["Integration VM"]
    installer["Installer VM"]
    security["Installed security"]
    fuzz["Source fuzz (after integration / browser / installer)"]
    summary["Summary"]
    repo --> gate
    gate --> static --> qualified
    gate --> unit --> qualified
    gate --> proof --> summary
    qualified --> prepare
    prepare --> integ --> fuzz
    prepare --> installer --> fuzz
    prepare --> security --> summary
    unit --> browser --> fuzz
    fuzz --> summary
```

- Source guard: `scripts/check-architecture-boundary.py` rejects app names in designated generic compiler/config files. It does not prove absence of all implicit coupling.
- Behavioral tests: Go tests validate types, policies, transaction failure/recovery, generation and adapters; Python and JavaScript tests cover cross-surface contract, security and browser behavior. Nix VM configurations and QEMU scripts exercise installed/native systems.
- Gobra: package-local jobs and verification stubs provide a distinct verification surface; deliberate-violation controls are part of the proof runner. Treat `trusted` boundaries, external programs, syscalls and actual Nix/systemd evaluation as assumptions requiring integration tests. The proof job is included in the CI summary but is not listed in the qualification job's direct prerequisites.
- CI graph evidence: [.github/workflows/ci.yml](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/.github/workflows/ci.yml), [Gobra runner](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/scripts/gobra-check.sh), [reference Nix tests](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/tests/nixos), [installed/QEMU harness](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/scripts/qemu-test.sh), [actual boundary tests](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/tests/test_architecture_boundary.py).

### Coupling observations for future model refinement

1. **Separate convergence milestones.** Desired edit → generation selection → native activation → Authentik blueprint application are not one atomic operation. Preserve these as distinct statuses in any future architecture tooling.
2. **Privilege crossings are chiefly process and file boundaries.** Imports alone understate coupling. Nix wrappers pin binary paths/config; setup, secrets, state and update operations interact through subprocesses and native units. Model both the call graph and the trust/authority graph.
3. **Two bootstrap conditions, not one.** Completed setup and runtime secrets readiness are independent; mounted ZFS and valid current projections are additional feasibility gates. A ready marker alone is not proof the full appliance is healthy.
4. **Application-specific defaults vs. generic compiler.** Native services retain upstream implementation and Nix package configuration; service policy is mutable after seeding. The compiler must not acquire per-application lifecycle behavior. Conversely native services marked platform-owned are not ordinary mutable managed workload owners.
5. **Multiple recovery domains.** V2 desired revision rollback, systemd link/unit rollback, secret swap rollback, setup resume, control-state restore, NixOS generation rollback and data backup are separate mechanisms with different scopes. None is a universal rollback.

### Validation performed for this snapshot

- Confirmed local checkout and GitHub `main` resolve to the same baseline commit. Read only source/code/config/schema and the repository agent guide for change placement.
- Checked 117 relative links, balanced fences (10 Mermaid diagrams), whitespace, 1,199 structured source references, exact retained source expressions and anchored statements, and all 23 seed dependency targets/sites. Extracted normal-source local Go imports and checked all targets exist and the graph is acyclic. Diagrams were not rendered. This is static enumeration, not a Go build or a path-complete call graph.
- `python3 scripts/check-architecture-boundary.py` passed (73 generic paths).
- Attempted `python3 -m unittest tests.test_architecture_boundary`; test module initialization could not build `nas-keepass-setup` because this executor's `go` reports `Go: Unknown option: build`. No Go, Nix, Gobra, native service, VM or browser tests were executed successfully in this work. No deployment claim is made.
- This model contains source-level native unit declarations and runtime templates, not an evaluated unit graph for a specific appliance, exhaustive function call graph, dependency call counts, or runtime observations. Optional profiles and feature gates mean an installed appliance can have a subset of the shown paths.
