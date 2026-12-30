# NixOS NAS 0.1.27

NixOS NAS is a NixOS-based NAS appliance that keeps storage, identity, secrets, applications, and recovery paths explicit and independently understandable: each setting is owned by exactly one interface. The core stack is ZFS or Btrfs (+ optional LUKS2) + CopyParty + Authentik + Cockpit + KeePassXC-backed secrets.

## Features

- ZFS (with Sanoid/Syncoid) or Btrfs (+ optional per-disk LUKS2) pool management with snapshots and replication, plus backups with Hangar, a Cockpit page for Restic.
- Single sign-on through Authentik, which supports MFA. Turn MFA on for administrators after setup.
- File sharing with volumes, ACLs, quotas, share links, and WebDAV through CopyParty.
- Web administration through Cockpit and guided browser first-start setup.
- Machine secrets in a KeePassXC database, staged under `/run` only while the system is unlocked.
- Optional Syncthing, Vaultwarden, virtualization, and a VictoriaMetrics/Telegraf observability stack.
- Out-of-band cold-boot recovery through console, provisioned SSH recovery access, or hardware KVM; `nas-state` export/restore and Restic backups.

## Release status

> **Release status:** 0.1.27 is a development release. CI attaches a QEMU-tested installer ISO alongside the source archive, but the release is not yet hardware-qualified as an install-ready appliance image until the real-hardware and recovery drills pass; see [`docs/development/release-checklist.md`](docs/development/release-checklist.md).

An operator starts each release by hand for a `main` commit whose CI run succeeded. See [releases](docs/development/releases.md).

**Version note:** `VERSION` holds the project/release version. The `system.stateVersion = "26.05"` value in `machine/local.nix` is the NixOS compatibility baseline for stateful module defaults; it is not the project version and must not be changed merely to match a project release.

## Getting started

1. Write the installer image of the [newest release](https://github.com/TheDirepack/Nix-nas/releases) to a USB stick and start the machine from it.
2. Answer its questions: system disk, network interface, name, recovery administrator. It erases only the disk that you name and confirm.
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
| Storage state across snapshot, replication, and backup layers | ZFS (Sanoid/Syncoid) or Btrfs (`nas-storage` + LUKS2) + Restic |
| Metrics collection, history, and alert evaluation | Telegraf + VictoriaMetrics (+ vmalert) |

The complete authority map is in [`docs/src/admin/service-map.md`](docs/src/admin/service-map.md).

## Recovery model

Protected services stay stopped until secrets and storage checks succeed. No browser management endpoint, including Cockpit, is exposed while locked. Keep local console, a provisioned SSH recovery key, or hardware KVM access for the local PAM administrator; Authentik membership does not grant host access. Mutable appliance state can be exported, validated, compared, and restored with `nas-state`, while storage snapshots/replication (ZFS or Btrfs) and Restic cover different recovery layers.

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

Run full NixOS/QEMU validation on a capable Linux builder:

```bash
nix develop .#qemu-test -c ./scripts/qemu-test.sh all
```

An install-ready release additionally requires the evidence in [`docs/development/release-checklist.md`](docs/development/release-checklist.md).

## License

GPL-2.0-or-later: version 2 of the GNU General Public License, or any later version. [`licenses/`](licenses/README.md) has the details and the licences of the libraries.
