# Code map

## NixOS module

| Area | Primary files | Notes |
|---|---|---|
| Options | `modules/nas/options/*.nix` | Public appliance configuration contract. |
| Validation | `modules/nas/config/validation.nix` | Evaluation-time safety assertions. |
| Core services | `modules/nas/config/systemd-services.nix`, `application-services.nix` | Native upstream applications and appliance units. |
| Managed Services V2 | `managed-services.nix`, `managed-services-seed-v2.nix`, `managed-services-helpers.nix`, `managed-services-lifecycle.nix`, `managed-services-authentik-blueprint.nix`, `managed-services-backup-profile.nix`, `managed-services-compose-import.nix`, `managed-services-generations.nix`, `managed-services-network-platform.nix`, `managed-services-transactions.nix` (all under `modules/nas/config/`) | Single complete V3 seed (baseline + operations + backup + platform), seed-once bootstrap, finite reconciliation; no continuous regeneration. Shared helpers (`daemon`, `job`, `portListener`, etc.) live once in `managed-services-helpers.nix`; generations, transactions, backup, network, compose-import, and blueprint fragments are split per concern but aggregated in the seed. |
| Proxy/auth | `modules/nas/config/reverse-proxy.nix`, `caddy-bootstrap.nix`, `modules/nas/internal/caddy-helpers.nix`, `go/cmd/nas-v2/caddy.go` | Caddy + Authentik trusted-header and request-time authorization boundary. `caddy-bootstrap.nix` selects the Authentik-gated first-start routes before setup, Authentik sign-in plus the `nas_admin`-gated `/unlock/` page after setup while secrets are inactive (falling back to a static notice when Authentik is down), and the managed configuration after activation; app routes are data in `services.yaml`, not Caddy branches. |
| Storage | `modules/nas/config/storage-monitoring.nix`, `modules/nas/internal/zfs-tools.nix`, `modules/nas/internal/backup-policy.nix` | ZFS, snapshots, restore verification, replication, and Restic integration. `backup-policy.nix` is the one repository/readiness policy shared by validation, the Restic units, and `nas-backup-status`. |
| Observability | `modules/nas/config/observability.nix`, `alertmanager-ntfy.nix`, `scripts/lib/render-alertmanager-ntfy-config.py` | VictoriaMetrics, Telegraf, vmalert, upstream Alertmanager, optional Grafana/ntfy bridge and runtime credentials. |
| Identity/capability policy | `go/cmd/nas-v2/blueprint.go`, `schemas/managed-services-v3.schema.json` | Appliance identity capability/group contract. V2 creates `application.<service>.<capability>` objects while Authentik owns assignments. |
| Command packaging | `modules/nas/internal/account-tools.nix` | Installs the Go V2 entry points, finite control wrappers, and Authentik blueprint. |
| Documentation/UI packaging | `modules/nas/internal/documentation-tools.nix` | Builds mdBook references and the Cockpit plugin. |

`modules/nas/internal/default.nix` merges internal contexts with duplicate-name detection. New helpers should stay local unless multiple configuration modules consume them.

Managed Services V2 has one mutable desired-state authority: `/var/lib/nas-control/services.yaml` (revision = sha256 of exact bytes). `JSON Schema` at `/etc/nas-control/managed-services-v3.schema.json` is the structural/UI contract. The baseline, operation, backup, and platform declarations are all aggregated into `managed-services-seed-v2.nix` with shared data/helper definitions in `managed-services-helpers.nix` (imported, not duplicated); the restic timer override and native-dump services live beside the Restic service in `storage-monitoring.nix`. `features.json` is gone.

## Appliance services

| Entry point/module | Responsibility | Main tests |
|---|---|---|
| `nas_setup.py` | First-run orchestration, guarded storage creation, runtime account commands | `test_setup.py` |
| `nas_setup_config.py` | Setup schema, normalization, and secure secret-file input | `test_setup.py` |
| `nas_setup_first_start.py` | Pure systemd first-start job request and secret-payload validation | `test_setup_first_start.py` |
| `nas_identity_sync.py` | Authentik and Syncthing I/O/reconciliation entry point | `test_identity_sync.py` |
| `nas_identity_model.py` | Pure identity, account-plan, and Syncthing desired-state model | `test_identity_sync.py` |
| `nas_cockpit_api.py` | Private Cockpit action worker and first-start Unix socket, including peer and setup capability checks | `test_cockpit_api.py` |
| `go/cmd/nas-backup-status`, `go/internal/backupstatus` | `nas-backup-status`: classifies the configured Restic repository location without printing it, records unit results, and gates installation readiness; consumes the Nix policy from `modules/nas/internal/backup-policy.nix` | `backupstatus_test.go`, `test_backup_status.py`, `tests/nixos/backup-policy-eval.nix` |
| `nas_backup_status.py` | Python status reader still imported by the Cockpit worker until it is ported | `test_backup_status.py` |
| `go/internal/oplock`, `go/cmd/nas-operation-run` | `nas-operation-run` and the Go side of the cross-process mutation flock; class labels constrain nested work and active metadata is advisory | `oplock_test.go`, `main_test.go`, `test_operation_lock.py` |
| `nas_operation_lock.py` | Python flock helpers still imported by the unported services | `test_operation_lock.py`, `test_cockpit_api.py` |
| `nas_operation_journal.py` | Durable resumable-operation phases and manual-recovery stop semantics | `test_setup.py`, `test_identity_sync.py` |
| `nas_state.py` | State export, manifest and registry policy, bounded tar decoding, drift, quiesce, and restore recovery | `test_state.py`, `test_state_archive_bounds.py`, `test_v2_state_authority.py` |
| `nas_doctor.py` | Unified appliance diagnostics and V2 desired/effective drift detection (absorbs legacy state-authority migration checks) | `test_doctor.py` |
| `nas_syncthing_devices.py` | Narrow user-attribute parser/validator | `test_syncthing_devices.py` |
| `nas_common.py` | Shared appliance parsing and policy helpers | `test_common.py`, `test_contract_identity.py` |
| `nas_logging.py` | Redacted bounded JSON operation records for journald | `test_logging.py` |
| `go/internal/nascommon`, `naslog`, `opjournal`, `syncthing` | Go ports of the shared helpers, log redaction, operation journal and Syncthing device validation, for the services still being ported | package tests |
| `go/internal/v2spec` | YAML 1.2 parsing (rejects empty/null), V3 schema validation, normalization, semantic validation, and effective-state compilation | `test_v2_spec.py` |
| `go/cmd/nas-v2/bootstrap.go` | Seed-once: validates one complete V3 seed and atomically creates `services.yaml` once (with flock) | `test_v2_bootstrap.py`, `test_v2_seed_aggregation.py` |
| `go/internal/v2spec/compile.go`, `go/cmd/nas-v2/apply_budget.go` | Deterministic plans and dependency-derived apply deadlines | `test_v2_plan_apply.py`, `test_v2_apply_budget.py` |
| `go/cmd/nas-v2/main.go`, `apply.go`, `apply_projection.go` | Multicall dispatch, offline compilation, and locked reconciliation | `test_v2_cli.py`, `test_v2_native_apply.py`, `test_v2_boundary.py` |
| `go/cmd/nas-v2/control.go`, `go/cmd/nas-v2/editor.go` | Finite status/document/edit/reconcile API, revision-safe CAS (sha256), comment-preserving atomic edits | `test_v2_editor.py`, `test_v2_revision.py` |
| `go/cmd/nas-v2/systemd_projection.go`, `systemd_reconcile.go`, `activation.go`, `generation.go` | Systemd and Quadlet lifecycle, attachment wiring, activation, and generation bookkeeping | `test_v2_systemd*.py`, `test_v2_generation.py`, `test_v2_restore_wiring.py` |
| `go/cmd/nas-v2/quadlet_projection.go` | Direct OCI/Quadlet projection | `test_v2_quadlet.py` |
| `go/cmd/nas-v2/compose_projection.go`, `compose_import.go` | Compose overrides and isolated import of Compose workloads | `test_v2_compose.py`, `test_v2_compose_systemd.py`, `test_v2_compose_projection.py` |
| `go/cmd/nas-v2/libvirt.go`, `native_validation.go` | Libvirt XML projection, native validation, and transient VM lifecycle | `test_v2_libvirt.py` |
| `go/cmd/nas-v2/session.go`, `session_projection.go` | OCI session launch, descriptors, lifecycle targets, and resource and network projection | `test_v2_session.py`, `session_projection_test.go` |
| `go/cmd/nas-v2/platform_probe.go`, `quadlet_projection.go`, `libvirt_projection.go` | Accelerator discovery and projection for device nodes, CDI, and VM passthrough | `test_v2_accelerator.py` |
| `go/cmd/nas-v2/podman_network.go`, `firewalld.go`, `nmstate.go` | Isolated Podman networks, host networking, and firewall policy | `test_v2_podman_network.py`, `test_v2_firewalld.py`, `test_v2_firewalld_stateless.py`, `test_v2_network_semantics.py`, `test_v2_nmstate.py` |
| `go/cmd/nas-v2/caddy.go`, `portal.go` | Caddy routing, request-time authorization, and portal metadata | `test_v2_caddy.py` |
| `go/cmd/nas-v2/backup_projection.go`, `backup_runtime.go`, `backup_verify.go` | Backup inventory, preparation, cleanup, and restore verification | `test_v2_backup.py`, `backup_runtime_test.go`, `test_v2_backup_cleanup_recovery.py`, `test_v2_native_dump.py` |
| `go/cmd/nas-v2/source_watch.go`, `history.go` | Source watching and desired-state history | `test_v2_source_watch.py`, `test_v2_history.py` |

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
- `go/cmd/nas-setup-storage/` applies the confirmed plan in a transient root unit with host device access. It rechecks disk identity and use before each destructive command and calls the installed ZFS lifecycle helpers for encrypted creation and mount verification.
- `go/cmd/nas-zfs/` implements managed lock, unlock, encrypted creation, and recovery-key export. The wrappers in `modules/nas/internal/zfs-tools.nix` preserve the installed command names and the setup and activation call paths.

## Cockpit CLI

- `go/cmd/nas-cockpit-api/` owns the installed CLI's root check, fixed action table, and typed request decoding. Nix pins the Python worker by absolute store path. The process hands JSON actions to the worker on stdin and preserves the worker's exit status and signals.
- The worker delegates to existing appliance authorities. Caddy and Authentik authorize the browser transport, and the first-start Unix server enforces peer, origin, and capability checks.

## Managed Services file transactions

`go/cmd/nas-v2/` provides the Go multicall binary. The installed systemd unit invokes `nas-v2 apply` by Nix store path. The command holds the desired-state flock from reading the source through storage preparation, staging, and generation publication. It calls `go/internal/v2apply/` in-process for file replacement and removal, read-back verification, directory sync, and direct-output rollback.

The reconciler discards a failed unpublished candidate and leaves the current generation selected. Direct output restores prior file contents and modes on handled errors. If restoration fails, the error names the affected path and any retained recovery copy. Interruption during a direct-output write can require reapplying the desired document.

## KeePass control plane

- `go/cmd/nas-secrets/`, `go/internal/nassecrets/` and `go/internal/txn/` own secret activation, protected-stack restart, and rollback.
- `go/cmd/nas-keepass-setup/` and `go/internal/setupkp/` own KDBX verification and creation. The Go secret package owns strength checks and scrypt verification, including the legacy migration check called by the Python setup worker.
- `modules/nas/internal/secret-tools.nix` packages the three commands and generates the activation configuration from Nix options.
- `go/internal/stateio/` implements extraction writes, HMAC and payload digest verification, and per-authority replace/remove for the installed `nas-state` wrapper. The wrapper selects its private helper by Nix store path. The source Python suite can still run without the helper. `scripts/go-coverage.py` runs the state tests with the Go helper enabled.

## Validation

- `scripts/preflight.sh`: small validation orchestrator.
- `scripts/validate-structure.py`: generic repository shape/version checks.
- `scripts/validate-repository-data.py`: JSON/TOML/schema checks.
- `tests/test_contract_*.py`: cross-file architecture and security contracts.
- `tests/test_browser_authz.py`, `tests/browser/authz.py`, `tests/browser/first-run-wizard.py`, `tests/vm/guest-test.sh`: browser authorization, no-direct-Cockpit, GUI first-start, and locked-boot recovery checks.
- `tests/test_v2_*.py`: V3 compiler, adapter, reconciliation, resource, session, and authority contracts.
- `scripts/qemu-test.sh`: native NixOS tests and full ISO install/reboot test.
- `scripts/gobra-check.sh` and `go/internal/v2request/` contain the V2 verification runner and contracts.

## Top-level data and specification directories

- `schemas/`: cross-process JSON schemas; `managed-services-v3.schema.json` is the V2 structural contract installed at `/etc/nas-control/`.
- `spec/managed-services/`: the consolidated Managed Services V2 specification (README authority, examples, and the mirrored schema copy kept byte-identical by `test_v2_reference.py`).
- `authentik/blueprints/`: repository-owned Authentik blueprints layered into the immutable runtime blueprint bundle.
- `policy/mkforce-allowlist.json`: the reviewed `lib.mkForce` allowlist validated by preflight.
- `installation/`: operator-facing disk-formatting examples (Disko) and pool layout guidance.
- `setup/`: first-run configuration examples plus the committed first-run wizard bundle (`setup/first-run-wizard/`).
- `web/locked/`: static fallback notice (no scripts, forms, or proxied routes); `web/unlock/`: the gated unlock page (same-origin script only).
