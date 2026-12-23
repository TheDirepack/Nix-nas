# NixOS NAS 0.1.27

NixOS NAS is a NixOS-based NAS appliance that keeps storage, identity, secrets, applications, and recovery paths explicit and independently understandable: each setting is owned by exactly one interface. The core stack is ZFS + CopyParty + Authentik + Cockpit + KeePassXC-backed secrets.

## Features

- ZFS pool management with snapshots and replication (Sanoid/Syncoid), plus Restic backups.
- Single sign-on through Authentik, which supports MFA. Turn MFA on for administrators after setup.
- File sharing with volumes, ACLs, quotas, share links, and WebDAV through CopyParty.
- Web administration through Cockpit and guided browser first-start setup.
- Machine secrets in a KeePassXC database, staged under `/run` only while the system is unlocked.
- Optional Syncthing, Vaultwarden, virtualization, and a VictoriaMetrics/Telegraf observability stack.
- Out-of-band cold-boot recovery through console, provisioned SSH recovery access, or hardware KVM; `nas-state` export/restore and Restic backups.

## Release status

> **Release status:** 0.1.27 is a source-only development artifact. It is not an install-ready appliance image until its exact Cockpit frontend, Nix closures, VM tests, installer path, and hardware recovery drills are qualified; see [`docs/development/release-checklist.md`](docs/development/release-checklist.md).

Releases are **manually started** from the GitHub Actions “Merge build and release” workflow on `main`. The workflow refuses publication unless the selected main commit is the exact result of a merged pull request and has already passed its push-triggered CI run. It then reuses that CI run's handoff artifacts, creates a separate release-only commit and tag, and publishes the source-only release. Ordinary merges and CI completion do not publish releases. See [manual releases](docs/development/automated-releases.md) for the qualification, versioning, credential, rerun, and publication policy.

**Version note:** `0.1.0` is the NixOS NAS project/release version. The `system.stateVersion = "26.05"` value in `local.nix` is the NixOS compatibility baseline for stateful module defaults; it is not the project version and must not be changed merely to match a project release.

## Getting started

You should be comfortable with Linux administration; NixOS basics help but are explained as they come up.

1. Boot the NixOS 26.11 minimal installer, partition the OS disk, and generate `hardware-configuration.nix`.
2. Edit `local.nix` (host ID, trusted LAN interface, boot loader, recovery administrator) and run `nixos-install` from the flake target `.#nas`.
3. Reboot and open `https://<hostname>.local/setup/`; sign in with the temporary `akadmin` Authentik password shown at the console.
4. Complete the browser setup wizard (administrator, data disks and pool layout, KeePassXC password). Its CLI backend owns validation and privileged execution.
5. Reboot, import the pool, unlock, and record your offline recovery material.

The full walkthrough is [Install and set up](docs/src/admin/installation.md).

## How the system is organized

Use the interface that owns the setting instead of maintaining duplicate configuration:

| Task | Owning interface |
|---|---|
| Appliance status, service policy, updates, reviewed host operations | Cockpit |
| Users, passwords, MFA, groups, application access | Authentik |
| File volumes, ACLs, quotas, share links, WebDAV policy | CopyParty |
| Machine secrets and encrypted-storage unlock material | KeePassXC + `nas-secrets` |
| Declarative installation and service wiring | NixOS |
| Storage state across snapshot, replication, and backup layers | ZFS + Sanoid/Syncoid + Restic |
| Metrics collection, history, and alert evaluation | Telegraf + VictoriaMetrics (+ vmalert) |

The complete authority map is in [`docs/src/admin/service-map.md`](docs/src/admin/service-map.md).

## Recovery model

Protected services stay stopped until secrets and storage checks succeed. No browser management endpoint, including Cockpit, is exposed while locked. Keep local console, a provisioned SSH recovery key, or hardware KVM access for the local PAM administrator; Authentik membership does not grant host access. Mutable appliance state can be exported, validated, compared, and restored with `nas-state`, while ZFS snapshots/replication and Restic cover different recovery layers.

Keep an offline copy of the recovery material listed in [`docs/operator/recovery.md`](docs/operator/recovery.md).

## Automatic updates

`nas.autoUpdate.enable = true` schedules the guarded update check/fetch/build workflow. It does **not** activate a new system generation unless `nas.autoUpdate.apply = true` is also set. Keeping `apply = false` is therefore a scheduled validation/check mode, not unattended updating.

## Documentation

- **Operator manual:** [`docs/src/`](docs/src/README.md) — installed into Cockpit and organized by task.
- **Installation walkthrough:** [`docs/src/admin/installation.md`](docs/src/admin/installation.md) — end-to-end install and first-start guide.
- **Recovery runbook:** [`docs/operator/recovery.md`](docs/operator/recovery.md) — long-form disaster recovery.
- **Security model:** [`SECURITY.md`](SECURITY.md) — trust and privilege boundaries.
- **Contributor guide:** [`CONTRIBUTING.md`](CONTRIBUTING.md) — development workflow and quality gates.
- **Agent handoff:** [`AGENTS.md`](AGENTS.md) — compact reading order for coding agents; operator procedures do not depend on it.
- **Development internals:** [`docs/development/`](docs/development/README.md) — architecture, tests, risks, and validation evidence.

## Development and validation

Development workflow, style, and release discipline are described in [`CONTRIBUTING.md`](CONTRIBUTING.md). `./scripts/preflight.sh` runs fast source checks before packaging.

Run the fast source/security/fuzz matrix:

```bash
./scripts/test-matrix.py fast --report test-evidence/fast.json
```

Run full NixOS/QEMU validation on a capable Linux builder:

```bash
nix develop .#qemu-test -c ./scripts/qemu-test.sh all
```

An install-ready release additionally requires the evidence in [`docs/development/release-checklist.md`](docs/development/release-checklist.md).
