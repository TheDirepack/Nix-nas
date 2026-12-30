# ADR-0007: Hangar runs the backups

## Status

Accepted

## Context

The project had its own Restic job: a Nix service, options for the repository and
its password, and a card in Cockpit. Everything except the start of a run needed a
terminal and a rebuild. There was one repository, no view of the snapshots, no
restore from the browser and no job for the files of the users.

[Hangar](https://github.com/ismetozalp/hangar) is a Cockpit page and a Python runner
for Restic under the Apache-2.0 licence. It has all of this, writes plain systemd
units and keeps plain Restic repositories. It is a young project with one maintainer.

## Decision

**Hangar owns the backups: repositories, jobs, schedules, retention, restores.** We
ship version 1.1.0 from the branch `nix-nas-1.1.0-2` of our fork,
[TheDirepack/hangar](https://github.com/TheDirepack/hangar), built by
`packages/hangar`. Each change is one commit. Corrections of general use are offered
upstream; [#5](https://github.com/ismetozalp/hangar/pull/5) and
[#6](https://github.com/ismetozalp/hangar/pull/6) are in version 1.0.11. The build runs the unit and
integration tests of upstream and of the fork. This is an exception to the rule that
[upstream packages stay unmodified](dependencies.md#upstream-packages-stay-unmodified).

**The NAS owns what surrounds a run**, in `modules/nas/config/backup.nix`:

| Subject | Owner |
|---|---|
| Repositories, jobs, schedules, unit files in `/etc/hangar` | Hangar's page |
| First copy of the job `nas` | Nix, once (`tmpfiles` type `C`) |
| Terms of every job: unlocked NAS, lock, alert, stop | Nix, as a drop-in of `hangar-backup@` |
| Data of a run | `nas-backup-tree`, called by the hooks of the job |
| Secrets of the repositories | `nas-backup-secrets` |
| Result of a run | `/var/lib/hangar/state`, written by the runner, read by `nas-backup-status` |
| Restore verification | `nas-backup-restore-verify`; Hangar has no equal |

ZFS snapshots and replication stay separate. They answer other failures.

### Buddy Backup

Buddy Backup is ours, in the fork, until upstream takes
[#12](https://github.com/ismetozalp/hangar/pull/12); then upstream owns it. The
workflow is Hangar's: adding and managing peers, configuring what each peer backs up,
and browsing and restoring backups.
Build it on Hangar's existing Restic repositories, jobs, schedules, retention,
run history, and restore UI. Submit shared behavior upstream. Keep any
Hangar changes for the Nix-nas KeePass integration in our Hangar fork, with
the vault service and its deployment configuration in Nix-nas.

On Nix-nas, store all persistent Buddy Backup settings and secrets in the
existing Hangar KeePass database, `NAS-backup.kdbx`. This includes peer
identities, connection settings, credentials, and Buddy-specific policy.
Use the existing `nas-backup-secrets` file interface so Hangar uses its normal
configuration and the vault governs persistence and access while locked.
Restic repositories hold the backup data, and Hangar keeps its usual run records.

Nix-nas supplies the prepared backup tree and verifies appliance restores.

Until upstream answers, our fork carries the open pull requests
[#9](https://github.com/ismetozalp/hangar/pull/9),
[#10](https://github.com/ismetozalp/hangar/pull/10),
[#11](https://github.com/ismetozalp/hangar/pull/11) and
[#12](https://github.com/ismetozalp/hangar/pull/12). Upstream has Buddy Backup off by
default. The package switches it on: without a buddy it is a page and no more.
`nas-buddy-backup.service` lets `hangar-buddy` write and start its units after the
unlock and stops them before the lock, because systemd cannot enable units here. If
that fails, there is an alert, the timer of `hangar-buddy` tries again, and the units
are part of the protected target, so the lock stops them all the same. The
port is open in the zones of the VPNs only.

**Unit files are in `/etc/hangar/units`.** NixOS builds `/etc/systemd/system` as a
read-only link into the store. `boot.extraSystemdUnitPaths` gives systemd a second
directory, and the fork changes one constant of Hangar. The fork keeps this scheduling patch. The package uses the upstream `hostManaged` and
`rescueImages` settings to disable update and rescue controls. System switches
leave the separately stored units alone, and the units start with the protected
target after unlock.

**The job reads one prepared tree.** `/run/nas-backup/tree` shows the dumps, the
snapshots and the state files read-only at their usual paths. The list of Hangar's
job is therefore one directory that never changes, although the applications do.
The tree is a unit of its own: when a job is killed, systemd still removes the
snapshots and dumps.

**Secrets come from a KeePass database through a file system.** Hangar and rclone
want files. `nas-backup-secrets` shows `/etc/hangar/repos`, `/etc/hangar/buddy` and
`/root/.config/rclone` with FUSE and stores each change in `NAS-backup.kdbx` before
it answers. The key of that database is an entry of the main vault, which
`nas-secrets activate` hands over as a systemd credential. The service never sees
the main vault or its password. While the NAS is locked, an empty read-only tmpfs
lies there. What the service admits is the proved rule `backuprule` (GOBRA-BKP-07).

**Installation, update and recovery of Hangar are off.** Nix installs the tools.
Commits of the fork remove the entry points and keep the code, so that merges from upstream stay
easy.

Rescue images with ReaR are disabled for now. If they are taken up later, start from
ReaR with an adapter for NixOS and from rear/rear#3672, which adds ZFS data pools. A
recovery must then never recreate a pool that survived: a pool that can be imported is
imported and left out of the layout.

## Consequences

- An administrator adds a backup in the browser, to any place that Restic or rclone
  can reach.
- We maintain the fork. A new version of Hangar needs a rebase, its tests, and a
  look at the unit text and the state file, which `backup.nix` and `backupstatus`
  read.
- The hooks of a job are commands of `root`, and the page needs `unsafe-eval` in its
  content security policy. See [known risks](known-risks.md).
- The runner is Python and runs as `root`. The admission of names and paths and the
  construction of the commands in `hangar-run` are candidates for proved Go code.

## How to replace Hangar

The repositories are plain Restic. `restic` with the password from `NAS-backup.kdbx`
opens them without any part of this project. A successor needs the drop-in, the
hooks and a status reader for its records; the tree, the secrets and the restore
verification do not depend on Hangar's page.
