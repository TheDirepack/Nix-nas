# Code map

## NixOS module

| Area | Primary files | Notes |
|---|---|---|
| Options | `modules/nas/options/*.nix` | Public appliance configuration contract. |
| Validation | `modules/nas/config/validation.nix` | Evaluation-time safety assertions. |
| Core services | `modules/nas/config/systemd-services.nix`, `application-services.nix` | Native upstream applications and appliance units. |
| Managed Services V2 | `managed-services.nix`, `managed-services-seed-v2.nix`, `managed-services-helpers.nix`, `managed-services-lifecycle.nix`, `managed-services-authentik-blueprint.nix`, `managed-services-backup-profile.nix`, `managed-services-compose-import.nix`, `managed-services-generations.nix`, `managed-services-network-platform.nix`, `managed-services-transactions.nix` (all under `modules/nas/config/`) | Single complete V3 seed (baseline + operations + backup + platform), seed-once bootstrap, finite reconciliation; no continuous regeneration. Shared helpers (`daemon`, `job`, `portListener`, etc.) live once in `managed-services-helpers.nix`; generations, transactions, backup, network, compose-import, and blueprint fragments are split per concern but aggregated in the seed. |
| Proxy/auth | `modules/nas/config/reverse-proxy.nix`, `caddy-bootstrap.nix`, `modules/nas/internal/caddy-helpers.nix`, `services/nas_v2_caddy.py` | Caddy + Authentik trusted-header and request-time authorization boundary. `caddy-bootstrap.nix` selects the Authentik-gated first-start routes before setup, Authentik sign-in plus the `nas_admin`-gated `/unlock/` page after setup while secrets are inactive (falling back to a static notice when Authentik is down), and the managed configuration after activation; app routes are data in `services.yaml`, not Caddy branches. |
| Storage | `modules/nas/config/storage-monitoring.nix`, `modules/nas/internal/zfs-tools.nix`, `modules/nas/internal/backup-policy.nix` | ZFS, snapshots, restore verification, replication, and Restic integration. `backup-policy.nix` is the one repository/readiness policy shared by validation, the Restic units, and `nas-backup-status`. |
| Observability | `modules/nas/config/observability.nix`, `alertmanager-ntfy.nix`, `scripts/lib/render-alertmanager-ntfy-config.py` | VictoriaMetrics, Telegraf, vmalert, upstream Alertmanager, optional Grafana/ntfy bridge and runtime credentials. |
| Identity/capability policy | `services/nas_v2_authentik_blueprint.py`, `schemas/managed-services-v3.schema.json` | Appliance identity capability/group contract; V2 creates `application.<service>.<capability>` objects, never assignments. |
| Command packaging | `modules/nas/internal/account-tools.nix` | Installs Python tools (`nas-managed-services`, `nas-managed-services-control`), finite V2 control aliases, and Authentik blueprint. |
| Documentation/UI packaging | `modules/nas/internal/documentation-tools.nix` | Builds mdBook references and the Cockpit plugin. |

`modules/nas/internal/default.nix` merges internal contexts with duplicate-name detection. New helpers should stay local unless multiple configuration modules consume them.

Managed Services V2 has one mutable desired-state authority: `/var/lib/nas-control/services.yaml` (revision = sha256 of exact bytes). `JSON Schema` at `/etc/nas-control/managed-services-v3.schema.json` is the structural/UI contract. The baseline, operation, backup, and platform declarations are all aggregated into `managed-services-seed-v2.nix` with shared data/helper definitions in `managed-services-helpers.nix` (imported, not duplicated); the restic timer override and native-dump services live beside the Restic service in `storage-monitoring.nix`. `features.json` is gone.

## Python services

| Entry point/module | Responsibility | Main tests |
|---|---|---|
| `nas_setup.py` | First-run orchestration, guarded storage creation, runtime account commands | `test_setup.py` |
| `nas_setup_config.py` | Setup schema, normalization, and secure secret-file input | `test_setup.py` |
| `nas_setup_first_start.py` | Pure systemd first-start job request and secret-payload validation | `test_setup_first_start.py` |
| `nas_identity_sync.py` | Authentik and Syncthing I/O/reconciliation entry point | `test_identity_sync.py` |
| `nas_identity_model.py` | Pure identity, account-plan, and Syncthing desired-state model | `test_identity_sync.py` |
| `nas_cockpit_api.py` | Private Cockpit action worker and first-start Unix socket, including peer and setup capability checks | `test_cockpit_api.py` |
| `nas_backup_status.py` | `nas-backup-status`: classifies the configured Restic repository location without printing it, records unit results, and gates installation readiness; consumes the Nix policy from `modules/nas/internal/backup-policy.nix`. The Go port is `go/internal/backupstatus/`, with the verified location rules in `go/internal/backuprule/` | `test_backup_status.py`, `tests/nixos/backup-policy-eval.nix` |
| `nas_operation_lock.py` | One cross-process mutation flock; class labels constrain nested work and active metadata is advisory | `test_operation_lock.py`, `test_cockpit_api.py` |
| `nas_operation_journal.py` | Durable resumable-operation phases and manual-recovery stop semantics | `test_setup.py`, `test_identity_sync.py` |
| `nas_state.py` | State export, manifest and registry policy, bounded tar decoding, drift, quiesce, and restore recovery | `test_state.py`, `test_state_archive_bounds.py`, `test_v2_state_authority.py` |
| `nas_doctor.py` | Unified appliance diagnostics and V2 desired/effective drift detection (absorbs legacy state-authority migration checks) | `test_doctor.py` |
| `nas_syncthing_devices.py` | Narrow user-attribute parser/validator | `test_syncthing_devices.py` |
| `nas_common.py` | Shared appliance parsing and policy helpers | `test_common.py`, `test_contract_identity.py` |
| `nas_logging.py` | Redacted bounded JSON operation records for journald | `test_logging.py` |
| `nas_v2_spec.py` | YAML 1.2 parsing (rejects empty/null), V3 schema validation, normalization, semantic validation, and effective-state compilation | `test_v2_spec.py` |
| `nas_v2_bootstrap.py` | Seed-once: validates one complete V3 seed and atomically creates `services.yaml` once (with flock) | `test_v2_bootstrap.py`, `test_v2_seed_aggregation.py` |
| `nas_v2_plan.py`, `nas_v2_apply.py`, `nas_v2_apply_budget.py` | Deterministic plans, dependency-derived finite deadlines, and the Go apply worker handoff | `test_v2_plan_apply.py`, `test_v2_apply_budget.py` |
| `nas_v2_cli.py`, `nas_v2_entry.py` | V2 offline CLI and finite reconcile entrypoint; CLI passes explicit apply options, entrypoint retains Nix environment defaults | `test_v2_cli.py`, `test_v2_entry.py`, `test_v2_boundary.py` |
| `nas_v2_control.py`, `nas_v2_editor.py` | Finite status/document/edit/reconcile API, revision-safe CAS (sha256), comment-preserving atomic edits | `test_v2_editor.py`, `test_v2_revision.py` |
| `nas_v2_systemd_native.py`, `nas_v2_systemd_attachments.py`, `nas_v2_systemd_reconcile.py`, `nas_v2_activation.py`, `nas_v2_generation.py` | Native systemd unit generation, Compose import lowering, attachment wiring, reconciliation, activation ordering, and generation bookkeeping | `test_v2_systemd*.py`, `test_v2_generation.py`, `test_v2_restore_wiring.py` |
| `nas_v2_quadlet.py` | Direct OCI/Quadlet projection | `test_v2_quadlet.py` |
| `nas_v2_compose.py`, `nas_v2_compose_import.py` | Compose override projection and legacy compose import for V2-owned cross-cutting policy | `test_v2_compose.py`, `test_v2_compose_systemd.py`, `test_v2_compose_projection.py` |
| `nas_v2_libvirt.py` | Libvirt/QEMU projection and explicit passthrough policy | `test_v2_libvirt.py` |
| `nas_v2_session.py` | Finite transient-session launch plus descriptor/resource/network projection; Podman is the direct systemd exec process (`ExecStopPost` cleanup, no supervisor process) | `test_v2_session.py`, `test_v2_session_projection.py` |
| `nas_v2_accelerator.py` | Generic accelerator resolution for device nodes, CDI, Compose targets, and VM passthrough (candidate for `hardware.nvidia` + CDI) | `test_v2_accelerator.py` |
| `nas_v2_network.py`, `nas_v2_podman_network.py`, `nas_v2_firewalld_reconcile.py`, `nas_v2_nmstate.py` | Combined V2 network policy: isolated Podman networks, firewalld policy, and NMState wiring (candidate for static `networking.firewall` absorption) | `test_v2_podman_network.py`, `test_v2_firewalld.py`, `test_v2_network_semantics.py`, `test_v2_nmstate.py` |
| `nas_v2_authentik_blueprint.py` | Generates stable `application.<service>.<capability>` objects without owning assignments | `test_v2_authentik_blueprint.py` |
| `nas_v2_caddy.py` | Request-time routing/auth projection (generic `proxy.*`, `requireHeaders`, `stripPrefix`, `onDemandWake`) | `test_v2_caddy.py` |
| `nas_v2_backup.py` | Resource-oriented backup inventory and finite preparation/cleanup jobs (freshness via stale-clear); absorbs the former runtime/native-dump modules | `test_v2_backup.py`, `test_v2_backup_runtime.py`, `test_v2_native_dump.py` |
| `nas_v2_readiness.py`, `nas_v2_exec_runner.py`, `nas_v2_source_watch.py`, `nas_v2_history.py`, `nas_v2_platform_probe.py` | Readiness probes, exec running, source watching, generation history, and platform capability probing | `test_v2_readiness.py`, `test_v2_exec_runner.py`, `test_v2_source_watch.py`, `test_v2_history.py`, `test_v2_platform_ownership.py` |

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

- `cockpit/src/index.jsx`: React 18 entry point, PatternFly stylesheet imports, and Cockpit dark-theme sync.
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

- `services/nas_setup.py` owns plan confirmation and the durable setup journal.
- `go/internal/nassetup/` and `go/internal/setupconfig/` are its Go port, which is not installed yet. `go/internal/setuprule/` holds the verified decisions they use: accepted names, disk approval, limits and secret lines.
- `go/internal/identity/` and `go/cmd/nas-identity-sync/` are the Go port of the identity services, which is not installed yet. `go/internal/identityrule/` holds the verified decisions they use: names and keys, credential endpoints, retries, administrator retention, group names, and Syncthing ownership and addresses.
- `go/cmd/nas-setup-storage/` applies the confirmed plan in a transient root unit with host device access. It rechecks disk identity and use before each destructive command and calls the installed ZFS lifecycle helpers for encrypted creation and mount verification.
- `go/cmd/nas-zfs/` implements managed lock, unlock, encrypted creation, and recovery-key export. The wrappers in `modules/nas/internal/zfs-tools.nix` preserve the installed command names and the setup and activation call paths.

## Cockpit CLI

- `go/cmd/nas-cockpit-api/` owns the installed CLI's root check, fixed action table, and typed request decoding. Nix pins the Python worker by absolute store path. The process hands JSON actions to the worker on stdin and preserves the worker's exit status and signals.
- The worker delegates to existing appliance authorities. Caddy and Authentik authorize the browser transport, and the first-start Unix server enforces peer, origin, and capability checks.

## Managed Services file transactions

`go/cmd/nas-v2-apply-worker/` receives rendered bundles over stdin.
`go/internal/v2apply/` owns staging, file replacement and removal, read-back
verification, directory sync, and direct-output rollback. The reconciler
holds the desired-state flock across both storage preparation and bundle
application. The worker inherits the lock descriptor so its mutations stay
serialized if the reconciler exits.

`nas_v2_entry.py` and `nas_v2_generation.py` still own candidate disposal and
generation publication. A failed unpublished write leaves the current
generation selected. Direct output restores prior file contents and modes on
handled errors. If restoration fails, the worker reports the affected path
and any retained recovery copy. A forced kill or power loss halfway through a
direct-output write can require reapplying the desired document.

For source-tree apply tests, build the worker with
`(cd go && go build -o /tmp/nas-v2-apply-worker ./cmd/nas-v2-apply-worker)`
and add its directory to `PATH`. The repository test harness can also build
it with an available Go toolchain. Nix adds the packaged worker to the CLI
and reconcile unit's command search paths.

## KeePass control plane

- `go/cmd/nas-secrets/`, `go/internal/nassecrets/` and `go/internal/txn/` own secret activation, protected-stack restart, and rollback.
- `go/cmd/nas-keepass-setup/` and `go/internal/setupkp/` own KDBX verification and creation. The Go secret package owns strength checks and scrypt verification, including the legacy migration check called by the Python setup worker.
- `modules/nas/internal/secret-tools.nix` packages the Go commands and generates the activation configuration from Nix options.
- `go/internal/stateio/` implements extraction writes, HMAC and payload digest verification, and per-authority replace/remove for the installed `nas-state` wrapper. The wrapper selects its private helper by Nix store path. The source Python suite can still run without the helper. `scripts/go-coverage.py` runs the state tests with the Go helper enabled.
- `go/internal/nasstate/` is the Go port of `nas-state`, not installed yet. It extracts in process through `stateio.Extraction`. `go/internal/staterule/` holds its verified member-name, identifier and size rules.

## Validation

- `scripts/preflight.sh`: small validation orchestrator.
- `scripts/validate-structure.py`: generic repository shape/version checks.
- `scripts/validate-repository-data.py`: JSON/TOML/schema checks.
- `tests/test_contract_*.py`: cross-file architecture and security contracts.
- `tests/test_browser_authz.py`, `tests/browser/authz.py`, `tests/browser/first-run-wizard.py`, `tests/vm/guest-test.sh`: browser authorization, no-direct-Cockpit, GUI first-start, and locked-boot recovery checks.
- `tests/test_v2_*.py`: V3 compiler, adapter, reconciliation, resource, session, and authority contracts.
- `scripts/qemu-test.sh`: native NixOS tests and full ISO install/reboot test.

## Top-level data and specification directories

- `schemas/`: cross-process JSON schemas; `managed-services-v3.schema.json` is the V2 structural contract installed at `/etc/nas-control/`.
- `spec/managed-services/`: the consolidated Managed Services V2 specification (README authority, examples, and the mirrored schema copy kept byte-identical by `test_v2_reference.py`).
- `authentik/blueprints/`: repository-owned Authentik blueprints layered into the immutable runtime blueprint bundle.
- `policy/mkforce-allowlist.json`: the reviewed `lib.mkForce` allowlist validated by preflight.
- `installation/`: operator-facing disk-formatting examples (Disko) and pool layout guidance.
- `setup/`: first-run configuration examples plus the committed first-run wizard bundle (`setup/first-run-wizard/`).
- `web/locked/`: static fallback notice (no scripts, forms, or proxied routes); `web/unlock/`: the gated unlock page (same-origin script only).
