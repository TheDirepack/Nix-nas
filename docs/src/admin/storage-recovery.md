# Storage installation and recovery

Storage formatting is deliberately separated from routine NixOS activation. The repository includes reviewed examples and a worksheet, but they are not automatically imported into the live system:

- `installation/disko-os-disk-example.nix`
- `installation/disko-fresh-pool-example.nix`
- `installation/pool-layout.md`

These are examples of what a Disko run will do, not something the NixOS configuration imports. For the first installation, follow [Install and set up](installation.md): it formats only the system disk, and the wizard creates the data pool.

## Before creating or recreating storage

1. Record the intended pool topology and dataset hierarchy.
2. Replace every placeholder with a stable `/dev/disk/by-id/...` path.
3. Confirm that each identifier resolves to the expected physical disk.
4. Inspect the generated destructive commands.
5. Back up all recoverable data.
6. Use formatting only for genuinely new storage.

For an existing pool, follow [Use an existing ZFS pool](existing-pool.md) rather than a fresh-format path.

## Recovery

To replace a failed disk or add one, see [Replace, add, and test disks](disks.md).

For pool import, encrypted-storage recovery, boot-device replacement, KeePass restore, Authentik restore, Syncoid replicas, Restic recovery, and post-restore verification, follow the [Recovery runbook](../reference/project-RECOVERY.md).

### Btrfs degraded mounts and LUKS2 header backups

- **Degraded mounts:** When a Btrfs pool is unlocked with a missing disk, the unlock guard mounts it `degraded,rw` only if enough disks remain to write full copies for both data and metadata profiles (for example, 3-disk `raid1` with 1 disk missing). A two-disk `raid1` pool missing a disk mounts `degraded,ro` so Btrfs cannot silently fall back to unredundant `single` chunks; replace the missing disk to restore read-write operation. The pool also stays read-only when the kernel refuses to write, which happens when a `single` chunk was on the missing disk. Then no disk can be replaced or added, because that needs a writable pool: copy the data that can still be read to another pool. If the missing disk still works, connect it again; otherwise create the pool anew and restore it.
- **LUKS2 header backups:** On an encrypted Btrfs pool, compressed LUKS2 headers are stored at `/var/lib/nas-storage/luks-headers/<pool>/<uuid>.hdr.gz` (mode `0600`) after pool creation and after every disk replacement or addition. System backups include `/var/lib/nas-storage` alongside `layout.json` (which records each disk's `luksUuid`), and `nas-doctor` checks header backup presence and integrity under `storage.luks-headers`. Refresh backups manually with `sudo nas-storage backup-luks-headers`.

## Recover missing setup evidence

If installation admission reports missing or inconsistent evidence, preserve the
OS disk and use the local console, provisioned recovery SSH key, or hardware KVM.
Inspect `sudo nas-setup status` and preserve any diagnostics before choosing a
recovery source. Do not create fresh-install evidence, delete a journal, or
re-run storage creation to make an existing appliance pass admission.

The completion report is `/var/lib/nas-setup/state.json` and the first-start
journal is `/var/lib/nas-setup/first-start-journal.json` on the OS filesystem.
Choose a trusted recovery point from the same appliance and compare its host,
plan and completion history against the surviving storage and identity state:

- **Remote backup:** inspect the backup inventory and restore those paths from
  an OS backup that actually includes them. Verify the recovery point and keep
  the original backup and current disk available for comparison.
- **Locked encrypted storage:** if a backup of the OS filesystem was kept on
  the data pool, use the documented encrypted-storage recovery procedure and
  the saved recovery key to access it. The data pool itself does not imply a
  copy of the OS setup evidence. Inspect the pool read-only first where
  practical, following the [Recovery runbook](../reference/project-RECOVERY.md).
- **Filesystem snapshots or disk backups:** inspect an OS filesystem snapshot
  or image and recover the original files from a consistent point. Prefer a
  copy or clone so the only surviving snapshot remains intact.
- **Git:** use the matching checkout to recover configuration and operator
  documentation. Git is not the authority for the runtime completion report,
  journal, credentials, or data; it cannot recreate lost setup evidence.

A `nas-state` bundle covers runtime-editable control configuration, not these
setup files. Its `nas-state validate` and `nas-state diff` commands are useful
for assessing that separate recovery set, but do not establish first-start
completion. Restore any setup files only from a trusted matching OS backup,
preserving root ownership and restrictive permissions. Then inspect
`sudo nas-setup status`, the journal and storage health; follow the existing
first-start recovery instructions for an incomplete or contradictory journal.
Verify identity, secrets activation, storage mounts and the normal browser
route using the runbook before resuming operation. If no trustworthy evidence
survives, keep setup blocked and investigate through the recovery plane;
absence of files alone does not prove a clean installation.
