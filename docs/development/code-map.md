# Code map

## NixOS module

| Area | Primary files | Notes |
|---|---|---|
| Options | `modules/nas/options/*.nix` | Public appliance configuration contract. |
| Validation | `modules/nas/config/validation.nix` | Evaluation-time safety assertions. |
| Core services | `modules/nas/config/systemd-services.nix`, `application-services.nix` | Native upstream applications and appliance units. |
| Managed Services V2 | `managed-services.nix`, `managed-services-seed-v2.nix`, `managed-services-helpers.nix`, `managed-services-lifecycle.nix`, `managed-services-authentik-blueprint.nix`, `managed-services-backup-profile.nix`, `managed-services-generations.nix`, `managed-services-network-platform.nix`, `managed-services-transactions.nix` (all under `modules/nas/config/`) | Single complete V3 seed (baseline + operations + backup + platform), seed-once bootstrap, finite reconciliation; no continuous regeneration. Shared helpers (`daemon`, `job`, `portListener`, etc.) live once in `managed-services-helpers.nix`; generations, transactions, backup, network, and blueprint fragments are split per concern but aggregated in the seed. |
| Proxy/auth | `modules/nas/config/reverse-proxy.nix`, `caddy-bootstrap.nix`, `modules/nas/internal/caddy-helpers.nix`, `go/cmd/nas-v2/caddy.go` | Caddy + Authentik trusted-header and request-time authorization boundary. `caddy-bootstrap.nix` selects the Authentik-gated first-start routes before setup, Authentik sign-in plus the `nas_admin`-gated `/unlock/` page after setup while secrets are inactive (falling back to a static notice when Authentik is down), and the managed configuration after activation; app routes are data in the desired state, not Caddy branches. |
| Storage | `modules/nas/config/storage-monitoring.nix`, `modules/nas/internal/zfs-tools.nix`, `modules/nas/internal/backup-policy.nix` | ZFS, snapshots, restore verification, replication, and Restic integration. `backup-policy.nix` is the one repository/readiness policy shared by validation, the Restic units, and `nas-backup-status`. |
| Observability | `modules/nas/config/observability.nix`, `alertmanager-ntfy.nix`, `go/cmd/nas-alertmanager-ntfy-config/` | VictoriaMetrics, Telegraf, vmalert, upstream Alertmanager, optional Grafana/ntfy bridge and runtime credentials. |
| Identity/capability policy | `go/cmd/nas-v2/blueprint.go`, `schemas/managed-services-v3.schema.json` | Appliance identity capability/group contract. V2 creates `application.<service>.<capability>` objects while Authentik owns assignments. |
| Command packaging | `modules/nas/internal/account-tools.nix` | Installs the Go V2 entry points, finite control wrappers, and Authentik blueprint. |
| Documentation/UI packaging | `modules/nas/internal/documentation-tools.nix` | Builds mdBook references and the Cockpit plugin. |

`modules/nas/internal/default.nix` merges internal contexts with duplicate-name detection. New helpers should stay local unless multiple configuration modules consume them.

Managed Services V2 has one mutable desired-state authority: the directory `/var/lib/nas-control/services/` with one YAML file per application (one revision covers the exact bytes of all files). `JSON Schema` at `/etc/nas-control/managed-services-v3.schema.json` is the structural/UI contract. The baseline, operation, backup, and platform declarations are all aggregated into `managed-services-seed-v2.nix` with shared data/helper definitions in `managed-services-helpers.nix` (imported, not duplicated); the restic timer override and native-dump services live beside the Restic service in `storage-monitoring.nix`. `features.json` is gone.

## Appliance services

| Entry point/module | Responsibility | Main tests |
|---|---|---|
| `go/cmd/nas-setup`, `go/internal/nassetup` | First-run orchestration, guarded storage creation, runtime account commands, first-start job worker | `go/internal/nassetup/*_test.go` |
| `go/internal/identityplan`, `go/internal/identityrule` | Verified identity decisions and the single-use approvals every mutating Authentik and Syncthing request needs | `identityplan/*_test.go`, `identity/approval_test.go`, `identity/freshness_test.go`, Gobra IDN-01..13 |
| `go/cmd/nas-identity-sync`, `go/internal/identity` | Authentik identity operations, account plans, and Syncthing reconciliation | `identity/*_test.go`, `test_setup_application_retirement.py` |
| `go/internal/cockpitapi`, `go/cmd/nas-cockpit-api` | In-process Cockpit action worker and first-start Unix socket: validated identifier types, `Authorized` peer proof, capability store, request framing | `cockpitapi/*_test.go`, `nas-cockpit-api/*_test.go`, `test_ws04_update_via_nas_update.py`, `test_setup_wizard.py` |
| `go/cmd/nas-backup-status`, `go/internal/backupstatus` | `nas-backup-status`: classifies the configured Restic repository location without printing it, records unit results, and gates installation readiness; consumes the Nix policy from `modules/nas/internal/backup-policy.nix` | `backupstatus_test.go`, `test_backup_status.py`, `tests/nixos/backup-policy-eval.nix` |
| `go/internal/oplock`, `go/cmd/nas-operation-run` | `nas-operation-run` and the Go side of the cross-process mutation flock; class labels constrain nested work and active metadata is advisory | `oplock_test.go`, `main_test.go`, `test_protected_restart_action.py` |
| `go/cmd/nas-state`, `go/internal/nasstate` | `nas-state`: signed state export, manifest and registry policy, bounded tar decoding, drift, quiesce, restore and restore recovery. Registry, manifest, journal and archive member names decode once into validated types; a bundle is extracted only after its manifest signature verified (`VerifiedBundle` then `Staging`) | `nasstate/*_test.go`, `test_state.py`, `test_v2_state_authority.py` |
| `go/internal/restorerule` | Gobra-verified restore decisions: archive member admission (only regular files and directories, each name once, no sparse records, bounded count, metadata and size), authority lookup that refuses an unknown name, payload set and top-level layout equality, digest verification of every captured payload, bundle format and producer compatibility, and rollback pruning (GOBRA-STATE-09..13); `go/internal/nasstate` performs the I/O and acts only on these verdicts | `restorerule/restorerule_test.go`, `nasstate/archive_test.go`, `nasstate/registry_test.go` |
| `go/internal/firststartrule`, `go/internal/firstrunrule` | Gobra-verified first-start decisions: which captured disks `setuprule.Approve` receives and the exact device list sent to the storage worker, storage intent and reconcile rules (GOBRA-FSR-01..03); manual-recovery steps, completion, final status, run admission, resume, job-document transitions and account bootstrap rules (GOBRA-FSR-04..06). `go/internal/nassetup` captures identities, runs effects and acts only on these verdicts | `firststartrule/firststartrule_test.go`, `firstrunrule/firstrunrule_test.go`, `nassetup/firststart_rules_test.go` |
| `go/internal/hardening`, `go/internal/lineio`, `go/internal/secret` | Gobra-verified secret handling: process dump and core-limit hardening before any secret input, one-bounded-line stdin reading, and the `Secret`, validated-value, payload, hash, verifier and sink types that keep secret bytes out of formatting, argv and logs (GOBRA-HARD-01..02, LINE-01..04, SEC-01..14) | `lineio/lineio_test.go`, `secret/*_test.go`, `test_secret_security_fuzz.py` |
| `go/internal/syspath`, `go/internal/hostfs` | Gobra-verified path and descriptor authority: `syspath` is the one clean-path, unit-name and account-name constructor set (GOBRA-PATH-01..06); `hostfs` performs descriptor-relative, `O_NOFOLLOW`, non-replacing file operations (GOBRA-FS-01..04) | `syspath/*_test.go`, `hostfs/hostfs_test.go` |
| `go/internal/cmdexec`, `go/internal/keepass` | Gobra-verified command construction: argv built only from typed arguments, root commands never given stdin, secret output captured into one wiped buffer, and the KeePass command surface that passes the password only on stdin (GOBRA-EXEC-01..05, KP-01..05); both jobs run in `--hyperMode extended` | `cmdexec/cmdexec_test.go`, `nassecrets` and `setupkp` tests |
| `go/internal/config` | Gobra-verified `NAS_SECRETS_CONFIG` loader: every path is a clean absolute `syspath.Abs`, the Authentik readiness URL is plain `http` without userinfo, the bootstrap email cannot escape its quotes (GOBRA-CFG-01) | `config/email_test.go`, `nassecrets` tests |
| `go/internal/staterule`, `go/internal/backuprule`, `go/internal/setuprule` | Gobra-verified decisions behind `nasstate`/`stateio`, `backupstatus` and `nassetup`: member names and bundle limits (STATE-04, STATE-07, STATE-08), backup repository location and mount-table decoding (BKP-01..03), and setup names, disk approval, retention, secret lines and interrupted-storage state (SET-01..05); the I/O packages act only on these verdicts | `staterule/staterule_test.go`, `backuprule/backuprule_test.go`, `setuprule/setuprule_test.go`, `nassetup/*_test.go` |
| `go/internal/v2policy`, `go/internal/v2service` | Gobra-verified Managed Services V2 policy decisions: host path containment and traversal refusal, storage and credential attachments, runtime, unit and workload shape, listener ports against the management plane, network isolation and VLAN rules, route path encoding, reserved route prefixes and the route registry, route authentication and capability references, GPU passthrough and dependency edges (GOBRA-V2P-01..15); `go/internal/v2spec` gathers the facts and acts only on these verdicts | `v2policy/v2policy_test.go`, `v2service/v2service_test.go`, `v2spec/policy_codes_test.go`, `v2spec/policy_test.go` |
| `go/cmd/nas-doctor`, `go/internal/nasdoctor` | `nas-doctor`: unified appliance diagnostics and V2 desired/effective drift detection through the `nas-v2` compiler | `nasdoctor/doctor_test.go`, `test_doctor.py` |
| `go/internal/nascommon`, `naslog`, `opjournal`, `syncthing`, `setupconfig`, `privfile` | Shared identity policy and subprocess helpers, log redaction, operation journal, Syncthing device validation, setup schema/first-start request validation, and the checked reader of private request and secret files | package tests |
| `go/internal/v2spec` | YAML 1.2 parsing (rejects empty/null), V3 schema validation, normalization, semantic validation, and effective-state compilation | `appliance_test.go` |
| `go/internal/v2store` | Desired-state authority: snapshots, revision, lock, atomic replacement of one or several files, and distribution of a document over application files | `v2store/store_test.go`, `test_v2_history.py` |
| `go/cmd/nas-v2/bootstrap.go` | Seed-once: validates the complete V3 seed and creates the application files in one step; adopts a former one-file authority | `test_v2_bootstrap.py` |
| `go/internal/v2spec/compile.go`, `go/cmd/nas-v2/apply_budget.go` | Deterministic plans and dependency-derived apply deadlines | `test_v2_plan_apply.py`, `test_v2_apply_budget.py` |
| `go/cmd/nas-v2/main.go`, `apply.go`, `apply_projection.go` | Multicall dispatch, offline compilation, and locked reconciliation | `test_v2_native_apply.py`, `test_v2_boundary.py` |
| `go/cmd/nas-v2/control.go`, `go/cmd/nas-v2/editor.go` | Finite status/document/edit/reconcile API, revision-safe CAS (sha256), comment-preserving atomic edits | `test_v2_editor.py`, `test_v2_revision.py` |
| `go/cmd/nas-v2/systemd_projection.go`, `systemd_reconcile.go`, `activation.go`, `generation.go` | Systemd and Quadlet lifecycle, attachment wiring, activation, and generation bookkeeping | `test_v2_systemd*.py`, `test_v2_generation.py`, `test_v2_restore_wiring.py` |
| `go/cmd/nas-v2/quadlet_projection.go` | Direct OCI/Quadlet projection | `appliance_test.go` |
| `go/cmd/nas-v2/python_projection.go` | Python application source, generated Containerfile and image build unit | `python_projection_test.go`, `appliance_test.go` |
| `go/cmd/nas-v2/compose_source.go`, `compose_projection.go` | Typed reader of a Compose file, and its translation to one Quadlet container for each Compose service | `compose_projection_test.go`, `appliance_test.go` |
| `go/cmd/nas-v2/libvirt.go`, `native_validation.go` | Libvirt XML projection, native validation, and transient VM lifecycle | `test_v2_libvirt.py` |
| `go/cmd/nas-v2/session.go`, `session_projection.go` | OCI session launch, descriptors, lifecycle targets, and resource and network projection | `test_v2_session.py`, `session_projection_test.go` |
| `go/cmd/nas-v2/platform_probe.go`, `quadlet_projection.go`, `libvirt_projection.go` | Accelerator discovery and projection for device nodes, CDI, and VM passthrough | `test_v2_accelerator.py` |
| `go/cmd/nas-v2/podman_network.go`, `firewall.go`, `network_projection.go`, `nmstate.go` | Isolated Podman networks, host networking, and firewall policy | `test_v2_firewalld_stateless.py`, `test_v2_nmstate.py` |
| `go/internal/firewallrule` | Gobra-verified management-plane guard: owned ports, port syntax, manifest admission, host reach (GOBRA-FW-01..05) | `firewallrule_test.go`, `test_firewall_management_contract.py`, `test_v2_firewalld_stateless.py` |
| `go/internal/oplockrule`, `go/internal/opjournalrule` | Gobra-verified operation admission: class set and cover, coordination-token grammar and child admission, `nas-operation-run` launch plan, forwarded token environment and command lookup, and journal open/acknowledge/recover decisions (GOBRA-OP-01..09); `go/internal/oplock`, `go/cmd/nas-operation-run` and `go/internal/opjournal` perform the I/O and act only on their verdicts | `oplockrule/*_test.go`, `opjournalrule/*_test.go`, `oplock/oplock_test.go`, `nas-operation-run/main_test.go`, `opjournal/opjournal_test.go` |
| `go/internal/inputrule` | Gobra-verified grammars of text from outside: identifiers, unit, dataset, interface and host names, numbers, CDI names, one-line values, and the admission of Quadlet and Compose text (GOBRA-IN-01..09). Admit new input here, not with a regular expression | `inputrule_test.go` |
| `go/internal/routerule` | Gobra-verified Caddy route policy: auth modes, directive order, header spoofing guards, capability gate (GOBRA-RT-01..06); rendered by `go/cmd/nas-v2/caddy.go` | `routerule_test.go`, `caddy_groups_test.go`, `test_v2_caddy*.py` |
| `go/cmd/nas-v2/caddy.go`, `portal.go` | Caddy routing, request-time authorization, and portal metadata | `appliance_test.go` |
| `go/cmd/nas-v2/backup_projection.go`, `backup_runtime.go`, `backup_verify.go` | Backup inventory, preparation, cleanup, and restore verification | `test_v2_backup.py`, `backup_runtime_test.go`, `test_v2_backup_cleanup_recovery.py` |
| `go/cmd/nas-v2/source_watch.go`, `history.go` | Source watching and desired-state history | `test_v2_history.py` |

The local-AI control plane (llama-swap, Open WebUI, the model downloader, and the Pi coding agent) has been removed; no `nas_ai_*` implementation remains. Do not restore it from history.

There is no `nas_feature_control.py` implementation and no installed `nas-feature-control` command; tests assert their absence. Do not restore the deleted gate/controller/reaper architecture to satisfy old tests or documentation.

Pure policy and schema helpers should contain no service-management side effects. Runtime adapters project normalized V3 state into native mechanisms and fail closed when a requested semantic cannot be represented.

`nas-v2 apply` delegates compilation to the reconciler once. Reconciler failures,
including invalid YAML or schema violations, return exit 1 with
`V2 reconcile failed: ...` on stderr and no success JSON. Offline commands
(`validate`, `effective`, `plan`) and exceptions escaping CLI dispatch return
exit 2 with a JSON error envelope. Callers must not assume apply failures use the
offline error format.

## Front end

- `cockpit/src/index.jsx`: React 19 entry point, PatternFly stylesheet imports, and Cockpit dark-theme sync.
- `cockpit/src/cockpit-dark-theme.js`: Cockpit theme bridge imported by the entry point.
- `cockpit/src/app.jsx`: single-page shell — section registry (`PAGES`), stock PatternFly `Nav`, alert stack, and a locked-state notice (Cockpit never collects the KeePass password).
- `cockpit/src/pages/`: one module per UI section (overview, services, applications, operations, source, setup — 6 pages); adding a section means one file plus one `PAGES` entry.
- `cockpit/src/components/`: shared presentation components (status label, output block, section header, link/service cards).
- `cockpit/src/hooks/`: `use-overview` data fetch and `use-mutation` busy/error/notice wrapper shared by all pages.
- `cockpit/src/schema-editor.jsx`, `cockpit/src/schema-model.js`: schema-driven desired-state form generated from the canonical V2 JSON Schema.
- Native systemd status and display labels come from `nas-managed-services-control`; the overview hook renders that CLI snapshot.
- `cockpit/src/api.js`: allowed Cockpit bridge invocations, including finite Managed Services document/status/edit calls and stdin-only secret delivery after browser authorization.
- `cockpit/src/view-model.js`: pure backend-to-view conversion and visibility policy.
- `cockpit/src/lib/format.js`: error-message and JSON display helpers.
- `cockpit/src/app.scss`: NAS-specific layout only; PatternFly owns component styling.
- `cockpit/build.js`: Starter Kit style esbuild/Sass source-to-package build and source-hash stale-output check.
- `cockpit/dist/`: generated React/PatternFly package payload installed by Nix; never edit it directly.
- `web/unlock/`, `go/cmd/nas-unlock-api/` and `go/internal/unlockapi/`: the `nas_admin`-gated browser unlock page and its root Unix-socket backend, which feeds `nas-secrets activate-stdin`.
- `web/locked/`: the static notice Caddy serves when the locked sign-in layer is unavailable.

Pure Cockpit API and view-model behavior has direct Node coverage. JSX component composition is checked structurally and through the built browser package in CI.

## First-start storage

- `go/internal/nassetup` owns plan confirmation and the durable setup journal.
- `go/cmd/nas-setup-storage/` applies the confirmed plan in a transient root unit with host device access. It rechecks disk identity and use before each destructive command and calls the installed ZFS lifecycle helpers for encrypted creation and mount verification.
- `go/cmd/nas-zfs/` implements managed lock, unlock, encrypted creation, and recovery-key export. The wrappers in `modules/nas/internal/zfs-tools.nix` preserve the installed command names and the setup and activation call paths.

## Cockpit CLI

- `go/cmd/nas-cockpit-api/` owns the installed CLI's root check, fixed action table, and typed request decoding; `worker.go` converts each payload into `go/internal/cockpitapi` identifier types and runs the action in-process.
- `go/internal/cockpitapi` delegates to existing appliance authorities as subprocesses (`nas-setup`, `nas-update`, `nas-managed-services-control`, `systemctl`, `zfs`). Caddy and Authentik authorize the browser transport; the first-start Unix server admits only root and the Caddy user (`Authorized`), checks origin, and requires a header capability (`JobAuthority`, `RebootAuthority`) for polling and reboot.

## Managed Services file transactions

`go/cmd/nas-v2/` provides the Go multicall binary. The installed systemd unit invokes `nas-v2 apply` by Nix store path. The command holds the desired-state flock from reading the source through storage preparation, staging, and generation publication. It calls `go/internal/v2apply/` in-process for file replacement and removal, read-back verification, directory sync, and direct-output rollback.

The reconciler discards a failed unpublished candidate and leaves the current generation selected. Direct output restores prior file contents and modes on handled errors. If restoration fails, the error names the affected path and any retained recovery copy. Interruption during a direct-output write can require reapplying the desired document.

## KeePass control plane

- `go/cmd/nas-secrets/`, `go/internal/nassecrets/` and `go/internal/txn/` own secret activation, protected-stack restart, and rollback.
- `go/cmd/nas-keepass-setup/` and `go/internal/setupkp/` own KDBX verification and creation. The Go secret package owns strength checks and scrypt verification, including the legacy migration check called by the setup worker.
- `modules/nas/internal/secret-tools.nix` packages the three commands and generates the activation configuration from Nix options.
- `go/internal/stateio/` is the library behind `nasstate`: extraction writes, HMAC and payload digest verification, and per-authority replace/remove, linked into `nas-state` with its Gobra job intact.

## Validation

- `scripts/preflight.sh`: small validation orchestrator.
- `scripts/validate-structure.py`: generic repository shape/version checks.
- `scripts/validate-repository-data.py`: JSON/TOML/schema checks.
- `tests/test_contract_*.py`: cross-file architecture and security contracts.
- `tests/test_browser_authz.py`, `tests/browser/authz.py`, `tests/browser/first-run-wizard.py`, `tests/vm/guest-test.sh`: browser authorization, no-direct-Cockpit, GUI first-start, and locked-boot recovery checks.
- `tests/test_v2_*.py`: V3 compiler, adapter, reconciliation, resource, session, and authority contracts.
- `scripts/qemu-test.sh`: native NixOS tests and full ISO install/reboot test.
- `scripts/gobra-check.sh` runs every Gobra job (`go/**/gobra.json`) and its negative controls in CI shards; the contracts are the `// @` annotations in each verified package and the trusted stubs are under `go/verification/`. See [gobra-requirements.md](gobra-requirements.md).

## Top-level data and specification directories

- `schemas/`: cross-process JSON schemas; `managed-services-v3.schema.json` is the V2 structural contract installed at `/etc/nas-control/`.
- `spec/managed-services/`: the consolidated Managed Services V2 specification (README authority, examples, and the mirrored schema copy kept byte-identical by `test_v2_reference.py`).
- `authentik/blueprints/`: repository-owned Authentik blueprints layered into the immutable runtime blueprint bundle.
- `policy/mkforce-allowlist.json`: the reviewed `lib.mkForce` allowlist validated by preflight.
- `installation/`: operator-facing disk-formatting examples (Disko) and pool layout guidance.
- `setup/`: first-run configuration examples plus the committed first-run wizard bundle (`setup/first-run-wizard/`).
- `web/locked/`: static fallback notice (no scripts, forms, or proxied routes); `web/unlock/`: the gated unlock page (same-origin script only).
