# Nix-NAS as-built architectural model

**Code baseline:** [`99143764cf65dc72121f81db666bb14649030057`](https://github.com/TheDirepack/Nix-nas/tree/99143764cf65dc72121f81db666bb14649030057), `VERSION=0.1.26`, 2026-12-19. This is a static model recovered from executable source, module definitions, schemas, frontend code and CI configuration; existing architecture/design documentation was not used as evidence. It describes the implementation at this revision, not a proposed architecture or a running host's evaluated configuration.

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

Evidence: [flake.nix](../../flake.nix), [base.nix](../../modules/nas/internal/base.nix), [application-services.nix](../../modules/nas/config/application-services.nix), [reverse-proxy.nix](../../modules/nas/config/reverse-proxy.nix), [managed-services.nix](../../modules/nas/config/managed-services.nix), [schema](../../schemas/managed-services-v3.schema.json).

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

Evidence: [module imports](../../modules/nas/default.nix), [helper composition](../../modules/nas/internal/default.nix), [local configuration](../../local.nix), [profiles](../../modules/profiles), [Go build/wrappers](../../modules/nas/internal/secret-tools.nix), [account wrappers](../../modules/nas/internal/account-tools.nix), [seed](../../modules/nas/config/managed-services-seed-v2.nix), [seed lifecycle](../../modules/nas/config/managed-services-lifecycle.nix), [boundary checker](../../scripts/check-architecture-boundary.py).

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

Evidence: [base paths](../../modules/nas/internal/base.nix), [desired generation wiring](../../modules/nas/config/managed-services.nix), [history](../../go/cmd/nas-v2/history.go), [generation](../../go/cmd/nas-v2/generation.go), [state registry](../../modules/nas/internal/account-tools.nix), [runtime links](../../modules/nas/config/system.nix), [secret config](../../modules/nas/internal/secret-tools.nix), [setup final state](../../go/internal/nassetup/firstrun.go), [backup jobs](../../modules/nas/config/storage-monitoring.nix).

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

Evidence: [frontend API](../../cockpit/src/api.js), [control.go](../../go/cmd/nas-v2/control.go), [editor.go](../../go/cmd/nas-v2/editor.go), [compile.go](../../go/cmd/nas-v2/compile.go), [apply.go](../../go/cmd/nas-v2/apply.go), [v2apply bundle](../../go/internal/v2apply/bundle.go), [generation.go](../../go/cmd/nas-v2/generation.go), [guard.go](../../go/cmd/nas-v2/guard.go), [systemd reconcile](../../go/cmd/nas-v2/systemd_reconcile.go), [transaction wiring](../../modules/nas/config/managed-services-transactions.nix), [generation watch](../../modules/nas/config/managed-services-generations.nix).

### Workload / policy model

The installed schema defines these independent dimensions (not an implicit app-specific registry):

- Workload: `daemon`, `job`, `session`; activation `persistent` or `on-demand`; idle timeout and schedules.
- Runtime type: `systemd`, `exec`, `python`, `quadlet`, `compose`, `vm`, `oci`. Runtime support is further constrained by compiler semantics and platform capabilities, not merely existence in the schema.
- Dependencies: `started`, `ready`, `completed`. Runtime descriptors, generated readiness gates, owner units, timers and attachments express lifecycle.
- Service modes exposed in the editor: `off`, `always`, `on-demand`. `managed=false` represents platform units whose lifecycle is not freely owned by the compiler.
- Exposure: HTTP(S)/Unix HTTP route targets, path/hostname exposure, public/identity/upstream authorization; TCP/UDP native listeners. Storage resources, credential references, non-secret managed files, network profiles and resource/sandbox policy are separate inputs.

Projection implementation: [v2spec](../../go/internal/v2spec), [v2service](../../go/internal/v2service), [v2policy](../../go/internal/v2policy), [systemd projection](../../go/cmd/nas-v2/systemd_projection.go), [workload units](../../go/cmd/nas-v2/systemd_workloads.go), [activation](../../go/cmd/nas-v2/activation.go), [readiness](../../go/cmd/nas-v2/readiness.go), [session](../../go/cmd/nas-v2/session.go), [Quadlet](../../go/cmd/nas-v2/quadlet_projection.go), [Compose](../../go/cmd/nas-v2/compose_projection.go), [VM](../../go/cmd/nas-v2/libvirt_projection.go), [network](../../go/cmd/nas-v2/network_projection.go), [firewall](../../go/cmd/nas-v2/firewall.go), [storage inventory](../../go/cmd/nas-v2/backup_projection.go).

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

**First-start:** Setup React UI → Caddy → `nas-setup-api.service` (`nas-cockpit-api serve`, Caddy-group Unix socket) → plan/review and bounded request → detached `nas-first-start-<job>.service` via systemd-run → `nas-setup`. Setup API checks peer identity, admission and job authority; job polling and reboot use server-issued header capabilities, because the initial Authentik session can become invalid during first-start. The worker has a different host-access profile from the API. Source: [setup HTTP routes](../../go/internal/cockpitapi/server.go), [first-start launcher](../../go/internal/cockpitapi/firststart.go), [worker drop-in](../../modules/nas/config/first-start-worker.nix).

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

Every stage returns an error before progressing; the journal/reconcile paths handle interruption. The schema and storage plan are checked separately from actual block-device provisioning. Source: [firstrun.go](../../go/internal/nassetup/firstrun.go), [plan.go](../../go/internal/nassetup/plan.go), [journal.go](../../go/internal/nassetup/journal.go), [storage.go](../../go/internal/nassetup/storage.go), [nas-setup-storage](../../go/cmd/nas-setup-storage/main.go).

**Unlock:** Locked Caddy routes admit an Authentik-authenticated administrator to `/unlock/` and `/unlock/api/*`. The API is a root Unix listener with peer admission and throttling; it passes a bounded KeePass password to the secrets activator on stdin. `nassecrets.App.activate` takes the secret lock, opens KeePass, stages private material, uses `txn` to swap runtime secrets, starts required services/ verifies readiness, then commits or aborts. Cryptographic dataset operations are separate `nas-zfs` commands; the protected target and ZFS mount guard gate managed reconciliation. Source: [unlock API](../../go/cmd/nas-unlock-api/main.go), [unlock package](../../go/internal/unlockapi), [secret activation](../../go/internal/nassecrets/activate.go), [txn](../../go/internal/txn), [ZFS lifecycle](../../go/cmd/nas-zfs/lifecycle.go), [Caddy mode selection](../../modules/nas/config/caddy-bootstrap.nix).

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

Upstream-native auth routes are rejected for on-demand socket activation because native upstream authentication would happen after waking the workload. For identity routes, Caddy discards client-controlled identity headers and derives trusted headers from forward auth. Cockpit is special: Caddy/outpost group admission protects a shared local privileged Cockpit session behind a restricted Unix socket, not a per-user Unix login. Its `nas-cockpit-api` CLI additionally checks root and an allow-listed command/payload. Direct recovery is separately configurable. Source: [Caddy renderer](../../go/cmd/nas-v2/caddy.go), [activation renderer](../../go/cmd/nas-v2/activation.go), [identity header registry](../../services/nas_policy/identity-headers.json), [application-services.nix](../../modules/nas/config/application-services.nix), [Cockpit dispatcher](../../go/cmd/nas-cockpit-api/main.go).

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

Evidence: [identity client](../../go/internal/identity/client.go), [identity commands](../../go/cmd/nas-identity-sync/main.go), [identity plan](../../go/internal/identityplan), [blueprint adapter](../../modules/nas/config/managed-services-authentik-blueprint.nix), [native importer](../../scripts/authentik-apply-blueprint.py), [operation runner](../../go/cmd/nas-operation-run/main.go), [operation lock](../../go/internal/oplock/oplock.go), [rules](../../go/internal/oplockrule/oplockrule.go), [state CLI](../../go/internal/nasstate/cli.go), [state registry](../../modules/nas/internal/account-tools.nix), [ZFS tools](../../modules/nas/internal/zfs-tools.nix), [backup](../../modules/nas/config/storage-monitoring.nix), [update](../../scripts/update-nas.sh).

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

Evidence: [all command packages](../../go/cmd), [internal packages](../../go/internal), [Go module](../../go/go.mod), [Nix command wrappers](../../modules/nas/internal/account-tools.nix), [secret and V2 packaging](../../modules/nas/internal/secret-tools.nix).

### Direct Go import graph

Extracted from non-test Go files under `go/cmd` and `go/internal` (normal build; excludes the `nasblackbox` alternate policy file and verification stubs). Entries are direct **imports**, not transitive dependencies. The target prefix is `internal/`; an empty list means no intra-module imports, not no dependencies. This deliberately includes small rule and I/O packages rather than hiding them in "utilities."

55 package directories, 228 normal non-test source files, 155 distinct direct intra-module import edges. 14 commands, 41 internal packages. No cycle in this extracted graph.

```text
cmd/nas-alertmanager-ntfy-config: hardening, secret
cmd/nas-backup-status: backupstatus
cmd/nas-cockpit-api: cockpitapi, hardening, nascommon
cmd/nas-doctor: nasdoctor, nasstate
cmd/nas-identity-sync: hardening, identity, nascommon, oplock, syspath
cmd/nas-keepass-setup: cmdexec, hardening, lineio, secret, setupkp, syspath
cmd/nas-operation-run: oplock, oplockrule
cmd/nas-secrets: cmdexec, config, hardening, lineio, nassecrets, txn
cmd/nas-setup: hardening, nassetup
cmd/nas-setup-storage: cmdexec, hardening, lineio, secret, setuprule, syspath
cmd/nas-state: nasstate
cmd/nas-unlock-api: cmdexec, hardening, syspath, unlockapi
cmd/nas-v2: firewallrule, routerule, syspath, v2apply, v2policy, v2request, v2service, v2spec
cmd/nas-zfs: cmdexec, config, hardening, lineio, nassecrets, secret, setuprule, syspath
internal/backuprule: -
internal/backupstatus: backuprule, setuprule, syspath
internal/cmdexec: secret
internal/cockpitapi: backupstatus, nascommon, naslog, oplock, secret, setupconfig, syspath
internal/config: keepass, syspath
internal/firewallrule: -
internal/hardening: -
internal/hostfs: syspath
internal/identity: hostfs, identityplan, identityrule, nascommon, opjournal, secret, setuprule, syncthing, syspath
internal/identityplan: identityrule
internal/identityrule: setuprule
internal/keepass: cmdexec, secret, syspath
internal/lineio: secret
internal/nascommon: naslog, routerule
internal/nasdoctor: nascommon, nasstate, oplock
internal/naslog: -
internal/nassecrets: cmdexec, config, hostfs, keepass, lineio, secret, syspath, txn
internal/nassetup: cmdexec, hostfs, nascommon, opjournal, oplock, privfile, secret, setupconfig, setupkp, setuprule, syspath
internal/nasstate: nascommon, opjournal, oplock, restorerule, setuprule, stateio, staterule, syspath
internal/opjournal: nascommon, naslog, opjournalrule
internal/opjournalrule: -
internal/oplock: oplockrule
internal/oplockrule: -
internal/privfile: -
internal/restorerule: staterule
internal/routerule: -
internal/secret: syspath
internal/setupconfig: nascommon, privfile, secret, setuprule, syncthing
internal/setupkp: cmdexec, hostfs, secret, syspath
internal/setuprule: syspath
internal/stateio: staterule
internal/staterule: syspath
internal/syncthing: identityrule, nascommon
internal/syspath: -
internal/txn: cmdexec, hostfs, syspath
internal/unlockapi: cmdexec, keepass, secret, syspath
internal/v2apply: v2request
internal/v2policy: routerule, syspath
internal/v2request: -
internal/v2service: firewallrule, syspath, v2policy
internal/v2spec: firewallrule, syspath, v2policy, v2request, v2service
```

Gobra opt-in jobs: 35 package-local `gobra.json` files at the baseline. This is proof-job inventory, not proof completion or coverage.

```text
cmd/nas-cockpit-api
cmd/nas-keepass-setup
cmd/nas-secrets
cmd/nas-setup-storage
cmd/nas-unlock-api
cmd/nas-v2
cmd/nas-zfs
internal/backuprule
internal/cmdexec
internal/cockpitapi
internal/config
internal/firewallrule
internal/hardening
internal/hostfs
internal/identityplan
internal/identityrule
internal/keepass
internal/lineio
internal/nassecrets
internal/opjournalrule
internal/oplockrule
internal/restorerule
internal/routerule
internal/secret
internal/setupkp
internal/setuprule
internal/stateio
internal/staterule
internal/syspath
internal/txn
internal/unlockapi
internal/v2apply
internal/v2policy
internal/v2request
internal/v2service
```

## 8. Verification model and limits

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
- CI graph evidence: [.github/workflows/ci.yml](../../.github/workflows/ci.yml), [Gobra runner](../../scripts/gobra-check.sh), [reference Nix tests](../../tests/nixos), [installed/QEMU harness](../../scripts/qemu-test.sh), [actual boundary tests](../../tests/test_architecture_boundary.py).

### Coupling observations for future model refinement

1. **Separate convergence milestones.** Desired edit → generation selection → native activation → Authentik blueprint application are not one atomic operation. Preserve these as distinct statuses in any future architecture tooling.
2. **Privilege crossings are chiefly process and file boundaries.** Imports alone understate coupling. Nix wrappers pin binary paths/config; setup, secrets, state and update operations interact through subprocesses and native units. Model both the call graph and the trust/authority graph.
3. **Two bootstrap conditions, not one.** Completed setup and runtime secrets readiness are independent; mounted ZFS and valid current projections are additional feasibility gates. A ready marker alone is not proof the full appliance is healthy.
4. **Application-specific defaults vs. generic compiler.** Native services retain upstream implementation and Nix package configuration; service policy is mutable after seeding. The compiler must not acquire per-application lifecycle behavior. Conversely native services marked platform-owned are not ordinary mutable managed workload owners.
5. **Multiple recovery domains.** V2 desired revision rollback, systemd link/unit rollback, secret swap rollback, setup resume, control-state restore, NixOS generation rollback and data backup are separate mechanisms with different scopes. None is a universal rollback.

### Validation performed for this snapshot

- Confirmed local checkout and GitHub `main` resolve to the same baseline commit. Read only source/code/config/schema and the repository agent guide for change placement.
- Checked all relative source links resolve to tracked files/directories; checked Markdown fences and whitespace. Extracted normal-source local Go imports and checked all targets exist and the graph is acyclic. This is static enumeration, not a Go build or a path-complete call graph.
- `python3 scripts/check-architecture-boundary.py` passed (73 generic paths).
- Attempted `python3 -m unittest tests.test_architecture_boundary`; test module initialization could not build `nas-keepass-setup` because this executor's `go` reports `Go: Unknown option: build`. No Go, Nix, Gobra, native service, VM or browser tests were executed successfully in this work. No deployment claim is made.
- This model remains at component/transaction granularity: no evaluated unit graph for a specific appliance, exhaustive function call graph, dependency call counts, or runtime observations. Optional profiles and feature gates mean an installed appliance can have a subset of the shown paths.
