# ADR-0006: Pools are described by capability

## Status

Accepted

## Context

Everything above the kernel assumed ZFS. Setup built `zpool` commands, the doctor
and the update parsed their output, and the backup named `.zfs/snapshot`. Nothing
said which disks ZFS cannot use. Setup erased the disks first and only then did
`zpool create` refuse a mirror whose disks differ in size, and it offered a
host-managed SMR disk, which ZFS cannot write to. Btrfs (#314), mergerfs with
SnapRAID (#315), zoned XFS (#316) and AnyRaid (#317) need other answers to the same
questions.

## Decision

**The record of a pool is joined, not stored.** Each fact has one owner:

| Fact | Owner |
|---|---|
| Backend, name, dataset and cipher of the pool | the choice of setup, `/var/lib/nas-storage/choice.env` |
| What the backend can do: checksums, encryption, snapshots, replication, mixed sizes, host-managed disks | `storageplanrule.CapabilitiesOf` |
| Zone model and size of a disk | the kernel, in sysfs |
| Layout of the pool, cipher of the dataset | the backend |

`nas-doctor --json` joins them in `pool`. The setup state and the plan do not repeat
them: a copy would be wrong after the first replaced disk.

**Copies exist only for a recovery.** `nas-setup record-storage` writes the choice,
the groups and the model, serial number and size of each disk to
`/var/lib/nas-storage/layout.json`. Setup runs it, and `nas-storage-record.service`
every hour. The backup holds the file, and every unlock copies it to the entry
`storage-layout` of the KeePassXC database. No command reads a copy to use a pool.
When a copy differs, the pool is right, and `storage.record` of the doctor says so.

**The pool is no Nix setting.** The operator chooses it in the wizard, and a rebuild
must not be able to point the NAS at another pool. `nas-setup` checks the choice with
the proved name rules and writes the file; the shell snippet `storageChoice` in
`modules/nas/internal/base.nix` gives it to every command and unit. Before setup, the
defaults there are what setup proposes.

**Presets go through the same rule.** `nassetup.storagePresets` proposes layouts for
the empty disks of one size and drops what `AllowPool` refuses. The operator can
change everything under **Advanced**.

**A proved rule refuses what cannot work.** `storageplanrule.AllowPool` takes the
backend, the layout and the facts of each disk and names the reason and the disk.
Setup asks it when it writes a plan, when it shows one and when it runs one.
`nas-setup-storage` reads the zone model again, directly before each erasure and
before it creates the pool; its proof demands the answer. `AllowEncryption` decides
about encryption.

- A host-aware disk accepts random writes and counts as conventional.
- A drive-managed SMR disk hides its zones. The kernel reports it as conventional,
  so the rule cannot know it.
- A zone model that this version does not know is refused.
- Disks of a mirror or RAIDZ may differ by 16 MiB, the limit of `zpool create`. A
  stripe may mix sizes.

**The boundary has two sides.** The Go package `storage` asks questions and handles
snapshots; setup, the doctor, the update and the backup use it and run no ZFS
command themselves. What changes storage stays in the commands of the backend, which
systemd starts and Gobra proves:

| Task | Command or unit |
|---|---|
| Create the pool and the dataset | `nas-setup-storage`, `nas-storage create-volume` |
| Unlock and lock | `nas-storage unlock`, `nas-storage lock`, `nas-storage-unlock.service` |
| Replace, add and test disks | `nas-cockpit-api disks-change` with the package `disks`, `nas-disk-test@.service` |
| Guard the mount | `nas-storage mount-check`, `nas-storage-mount-guard.service` |
| Snapshots, scrub, replication | `nas-storage snapshot`, `snapshot-due`, `scrub`, `replicate`; `nas-storage-snapshots.service`, `nas-storage-replication.service` |
| Checks of health, capacity and snapshots | `nas-storage check pool\|capacity\|snapshots`, `nas-storage-*-health.service` |

Every unit and command is named for the task, not for the backend, and asks at run time
which backend the operator chose. The units run no tool of a backend: `nas-storage` calls
Sanoid and Syncoid from the ZFS implementation of `storage.Backend`, and `btrfs`/`cryptsetup`
from the Btrfs implementation (`#314`), and the units do not name them. `storage.Backend`
is an interface implemented by both ZFS and Btrfs (with optional per-disk LUKS2 encryption).

## Consequences

- Btrfs (`#314`) implements `storage.Backend`, `storagelife`, and `nas-setup-storage`
  alongside ZFS, with optional per-disk LUKS2 encryption, compressed LUKS2 header backups,
  Gobra-proved layouts/usable-space/degraded-mount rules in `storageplanrule`, native
  scheduled snapshots/replication, and mixed-size wizard presets.
- Cockpit gets the health, the notice and the space of the pool from `storage` and
  shows no output of a command. Sanoid and Syncoid remain ZFS-only tools; Btrfs uses
  btrbk for the snapshot schedule, the retention and the replication, and `nas-storage-scrub.service`.
- The consistency `snapshot` of a V2 resource uses the chosen backend's snapshot
  mechanism (`storage.Backend`) and works on both ZFS and Btrfs.
