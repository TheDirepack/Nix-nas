# Security boundary architecture

**Code baseline:** [99143764cf65dc72121f81db666bb14649030057](https://github.com/TheDirepack/Nix-nas/tree/99143764cf65dc72121f81db666bb14649030057), version 0.1.26. Derived from tracked executable sources, annotations and configuration, not design documentation. [Architecture model](architecture-model.md) · [State-machine atlas](state-machine-model.md).

A boundary separates principals, privilege, authority or data exposure. Arrows show legitimate crossings, not exploit paths. Labels identify the principal and actual enforcement point. All restrictions are source-level declarations or checks; installed configuration, kernel enforcement and upstream service behavior still need testing.

## Network, identity and browser ingress

```mermaid
flowchart TB
    net["Untrusted LAN / browser / client"]
    fw["Host firewalld + trusted interface policy"]
    caddy["Caddy · TLS ingress / route policy"]
    auth["Authentik identity + outpost"]
    public["Public or upstream-native auth service"]
    managed["Identity-protected backend / on-demand socket"]
    sso["Shared privileged Cockpit bridge"]
    setup["Setup API · root Unix service"]
    unlock["Unlock API · root Unix service"]
    native["Native file/network service"]
    net -->|"B01: network admission"| fw
    fw -->|"B02: HTTP(S) ingress"| caddy
    caddy -->|"B03: identity forward-auth"| auth
    auth -->|"B04: trusted claims"| caddy
    caddy -->|"B05: public or native-auth route"| public
    caddy -->|"B06: authorized backend wake"| managed
    caddy -->|"B07: admin identity to shared root session"| sso
    caddy -->|"B08: first-start Unix socket"| setup
    caddy -->|"B09: locked-mode unlock"| unlock
    fw -->|"B10: native protocols"| native
```

- **B01 — network admission:** Configured firewalld baseline verifies exact interface/zone policy; depends on enabled configuration; network admission is not user authentication. [`modules/nas/config/network-firewall.nix:104`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/network-firewall.nix#L104); [`modules/nas/config/network-firewall.nix:204`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/network-firewall.nix#L204).
- **B02 — HTTP(S) ingress:** Caddy route selection changes with secret readiness; locked and bootstrap configs do not expose the full service set. [`modules/nas/config/caddy-bootstrap.nix:61`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/caddy-bootstrap.nix#L61); [`modules/nas/config/caddy-bootstrap.nix:404`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/caddy-bootstrap.nix#L404).
- **B03 — identity forward-auth:** Client-supplied identity headers are stripped; forward_auth obtains identity headers from Authentik outpost. [`go/cmd/nas-v2/caddy.go:179`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/caddy.go#L179); [`go/cmd/nas-v2/caddy.go:192`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/caddy.go#L192).
- **B04 — trusted claims:** Caddy rejects missing identity and required capability; authorization depends on the identity provider and generated route configuration. [`go/cmd/nas-v2/caddy.go:271`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/caddy.go#L271); [`go/cmd/nas-v2/caddy.go:273`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/caddy.go#L273).
- **B05 — public or native-auth route:** Public routes intentionally omit identity authentication; upstream-native auth remains the service responsibility. Upstream-native on-demand activation is refused. [`go/cmd/nas-v2/caddy.go:211`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/caddy.go#L211); [`go/internal/routerule/routerule.go:388`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/routerule/routerule.go#L388).
- **B06 — authorized backend wake:** Identity authorization and capability gate precede proxy/wake. Registry and route policy prevent arbitrary claimed identity headers; backend implementation remains trusted to consume them correctly. [`go/cmd/nas-v2/caddy.go:276`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/caddy.go#L276); [`go/cmd/nas-v2/caddy.go:289`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/caddy.go#L289).
- **B07 — admin identity to shared root session:** Dedicated root/Caddy group Unix socket mode 0660; SocketBindDeny prevents fallback TCP listen. Not individual Unix login or a per-user OS privilege boundary. [`modules/nas/config/application-services.nix:218`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/application-services.nix#L218); [`modules/nas/config/application-services.nix:244`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/application-services.nix#L244); [`go/internal/v2request/cockpit.go:12`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/v2request/cockpit.go#L12).
- **B08 — first-start Unix socket:** Root API socket limited to Caddy group; separate SO_PEERCRED peer policy and origin checks. Capability-protected job operations do not rely solely on still-valid browser session. [`go/internal/cockpitapi/server.go:78`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/cockpitapi/server.go#L78); [`go/internal/cockpitapi/server.go:313`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/cockpitapi/server.go#L313); [`go/internal/cockpitapi/server.go:409`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/cockpitapi/server.go#L409).
- **B09 — locked-mode unlock:** Locked-mode Caddy exposes unlock Unix socket; UID allow-list enforced by listener. Root endpoint must handle secrets before protected services start; this is not normal Authentik authentication. [`modules/nas/config/caddy-bootstrap.nix:110`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/caddy-bootstrap.nix#L110); [`go/cmd/nas-unlock-api/policy.go:20`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-unlock-api/policy.go#L20); [`go/internal/unlockapi/server.go:748`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/unlockapi/server.go#L748).
- **B10 — native protocols:** Native share and other service ports are separate from Caddy identity gate; rely on firewall and respective service authorization. [`modules/nas/internal/share-firewall.nix:10`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/internal/share-firewall.nix#L10); [`modules/nas/config/network-firewall.nix:48`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/network-firewall.nix#L48).

## Privilege and mutable control authority

```mermaid
flowchart TB
    admin["Operator / local admin or shared Cockpit root"]
    dispatch["Go allow-listed root dispatcher"]
    setup["Setup HTTP API / capability"]
    worker["Detached root first-start worker"]
    oplock["Operation lock + delegation"]
    desired["Mutable desired state / revision authority"]
    compiler["Go compiler / reconciliation"]
    host["Native root systemd, network, runtime API"]
    generation["Generated runtime config"]
    nix["Nix store / reviewed host configuration"]
    workloads["Managed processes / containers / VMs"]
    admin -->|"B11: privileged action admission"| dispatch
    setup -->|"B12: scoped job launch"| worker
    dispatch -->|"B13: serialize privileged operations"| oplock
    worker -->|"B14: first-run coordination"| oplock
    oplock -->|"B15: coordinated desired mutation"| desired
    desired -->|"B16: schema and policy compilation"| compiler
    nix -->|"B17: immutable host configuration"| compiler
    compiler -->|"B18: rooted publication"| generation
    generation -->|"B19: native activation"| host
    host -->|"B20: runtime isolation"| workloads
```

- **B11 — privileged action admission:** Root UID, action allow-list and validated arity/payload; shared root bridge remains a powerful principal. [`go/cmd/nas-cockpit-api/main.go:80`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-cockpit-api/main.go#L80); [`go/cmd/nas-cockpit-api/payload.go:17`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-cockpit-api/payload.go#L17).
- **B12 — scoped job launch:** Bounded setup payload, transient root unit, closed DevicePolicy and only /dev/zfs plus submitted devices; worker has broader write permissions than API. Reboot/poll authority is scoped by capability. [`go/internal/cockpitapi/firststart.go:119`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/cockpitapi/firststart.go#L119); [`go/internal/cockpitapi/firststart.go:120`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/cockpitapi/firststart.go#L120); [`go/internal/cockpitapi/firststart.go:151`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/cockpitapi/firststart.go#L151); [`go/internal/cockpitapi/capability.go:24`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/cockpitapi/capability.go#L24).
- **B13 — serialize privileged operations:** Root-controlled lock directory validation, no-follow lock opening, kernel flock and delegation; serialization not authentication on its own. [`go/internal/oplock/oplock.go:184`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/oplock/oplock.go#L184); [`go/internal/oplock/oplock.go:249`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/oplock/oplock.go#L249).
- **B14 — first-run coordination:** First-run lock covers operation classes; setup admission verifies completed state and original inputs before replay. [`go/internal/nassetup/firstrun.go:807`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L807); [`go/internal/nassetup/firstrun.go:312`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L312).
- **B15 — coordinated desired mutation:** Revision conflict and write authority belong to the control plane; desired YAML is treated as input requiring validation, not executable root commands. [`go/internal/v2request/publication.go:8`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/v2request/publication.go#L8); [`go/cmd/nas-v2/editor.go:46`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/editor.go#L46).
- **B16 — schema and policy compilation:** Route, service, firewall and path policies validate shape and admission; generated runtime behavior is separate from desired state. [`go/internal/v2service/service.go:33`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/v2service/service.go#L33); [`go/internal/routerule/routerule.go:388`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/routerule/routerule.go#L388).
- **B17 — immutable host configuration:** Nix builds and pins Go tools and wrapper config; trusted host generation is a higher-level authority than mutable service YAML. [`modules/nas/internal/secret-tools.nix:21`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/internal/secret-tools.nix#L21).
- **B18 — rooted publication:** File bundle validates paths and applies staged projection; proof scope for local paths does not guarantee native configuration. [`go/internal/v2apply/bundle.go:124`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/v2apply/bundle.go#L124); [`go/internal/v2apply/roots.go:171`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/v2apply/roots.go#L171).
- **B19 — native activation:** Generated systemd/service config is consumed by native mechanisms; rollback claim is a separate admission gate. [`go/internal/v2request/rollback.go:16`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/v2request/rollback.go#L16); [`go/cmd/nas-v2/systemd_projection.go:178`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/systemd_projection.go#L178).
- **B20 — runtime isolation:** Service sandbox, Podman runtime or VM isolation is configured by workload type. Not every workload has identical privilege, network or filesystem restrictions. [`go/cmd/nas-v2/systemd_projection.go:178`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/systemd_projection.go#L178); [`go/cmd/nas-v2/quadlet_projection.go:234`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/quadlet_projection.go#L234); [`go/cmd/nas-v2/libvirt_projection.go:133`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/libvirt_projection.go#L133).

## Secrets, storage, identity and recovery

```mermaid
flowchart TB
    password["Operator secret input"]
    secret["Go secret activation / KeePass session"]
    kdb["Boot-side KeePass authority"]
    run["Runtime secret tree / readiness marker"]
    zfs["ZFS key + encrypted dataset (if enabled)"]
    apps["Protected services"]
    idp["Authentik bootstrap and runtime credentials"]
    state["Mutable state + signed archive"]
    backup["External backup / restore staging"]
    admin["Explicit operator recovery"]
    password -->|"B21: bounded credential input"| secret
    kdb -->|"B22: credential database authority"| secret
    secret -->|"B23: transactional runtime publication"| run
    run -->|"B24: key release and mount"| zfs
    run -->|"B25: protected readiness"| apps
    secret -->|"B26: bootstrap/runtime credential handoff"| idp
    zfs -->|"B27: persistent mutable authority"| state
    state -->|"B28: export to approved backup location"| backup
    backup -->|"B29: validated restore"| state
    admin -->|"B30: explicit recovery authority"| secret
```

- **B21 — bounded credential input:** Single-line reader limits input and validates encoding; Go secret and hardening contracts do not guarantee physical memory erasure or external program behavior. [`go/internal/lineio/lineio.go:181`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/lineio/lineio.go#L181); [`go/internal/hardening/process.go:26`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/hardening/process.go#L26).
- **B22 — credential database authority:** Staged KeePass session opens database; setup verifies or creates under recovery policy, not replacement on arbitrary failure. [`go/internal/nassetup/firstrun.go:65`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L65); [`go/internal/keepass/keepass.go:245`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/keepass/keepass.go#L245).
- **B23 — transactional runtime publication:** Typed swap stops protected consumers, replaces tree and supports abort/rollback; native filesystem and service adapters are assumptions. [`go/internal/txn/txn.go:592`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/txn/txn.go#L592); [`go/internal/txn/txn.go:617`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/txn/txn.go#L617).
- **B24 — key release and mount:** Encrypted dataset key is loaded from configured key file, native ZFS checks properties; encryption is configuration-dependent. [`go/cmd/nas-zfs/lifecycle.go:185`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-zfs/lifecycle.go#L185); [`go/cmd/nas-zfs/lifecycle.go:100`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-zfs/lifecycle.go#L100).
- **B25 — protected readiness:** Service units require secret readiness; lock/rollback stops consumers. Marker is not proof every external service is healthy. [`modules/nas/config/systemd-services.nix:111`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/systemd-services.nix#L111); [`modules/nas/config/application-services.nix:310`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/application-services.nix#L310).
- **B26 — bootstrap/runtime credential handoff:** Credentials staged in private directories, boot-side identity remains a separate trust authority; account mutations use reviewed identity plan and typed approvals. [`modules/nas/config/application-services.nix:134`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/application-services.nix#L134); [`go/internal/identityplan/approval.go:140`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identityplan/approval.go#L140).
- **B27 — persistent mutable authority:** State/archive operations use controlled paths, staged extraction with no-follow and exclusive creation; signed manifests authenticate against configured key, not against malicious authorized writer. [`go/internal/stateio/api.go:36`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/stateio/api.go#L36); [`go/internal/stateio/extract.go:96`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/stateio/extract.go#L96).
- **B28 — export to approved backup location:** Backup location rule rejects same-pool targets; network destination depends on its own trust and retention policy. [`go/internal/backuprule/backuprule.go:92`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/backuprule/backuprule.go#L92); [`go/internal/stateio/signature.go:40`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/stateio/signature.go#L40).
- **B29 — validated restore:** Restore manager validates and stages bundle; compensation is separate and may fail, requiring explicit recovery. [`go/internal/nasstate/restore_flow.go:82`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nasstate/restore_flow.go#L82); [`go/internal/nasstate/restore_flow.go:259`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nasstate/restore_flow.go#L259).
- **B30 — explicit recovery authority:** Local privileged recovery is separate from browser identity; completed first-run state prevents reinitialization; manual recovery must be acknowledged. [`go/internal/nassetup/journal.go:688`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/journal.go#L688); [`go/internal/nassetup/journal.go:456`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/journal.go#L456).

## Observed CI qualification at this baseline

[CI run 50475931378](https://github.com/TheDirepack/Nix-nas/actions/runs/50475931378) reports successful source security/generated-configuration qualification and encrypted/unencrypted full-stack integration, but [installed appliance adversarial qualification](https://github.com/TheDirepack/Nix-nas/actions/runs/50475931378/job/155757415388) failed. All six Gobra shards passed. No failure log or root cause was inspected, so do not interpret job failure as proof of a particular vulnerability, nor assume the security boundaries are qualified.

## Trust assumptions and review targets

- Root, the Nix generation, kernel, systemd, native packages and the Authentik outpost are high-trust. A compromised Caddy service or shared root Cockpit bridge has a different blast radius from an ordinary browser user.
- TLS termination, native protocol authentication, service sandboxing, actual mount/key state and firewall zone behavior need evaluated/installed-system checks. Browser checks do not replace server-side admission.
- Operation locking is concurrency control, not identity proof. A capability is scoped authority, not an unrestricted login. Gobra rule predicates do not prove orchestration or real OS isolation.
- See [Gobra verification graph](gobra-verification-graph.md) for exact proof coverage and [state-machine atlas](state-machine-model.md) for recovery and failure branches.
