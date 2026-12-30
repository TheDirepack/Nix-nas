# Snapshots, replication, and backups

The appliance uses separate tools for separate recovery jobs. Do not treat a same-pool snapshot or backup as protection from loss of that pool.

- **Storage snapshots** (ZFS or Btrfs) are for "I deleted a file by accident". They are on the same pool.
- **Backups** go to another place. You set them up in **Hangar**, a page of Cockpit that uses Restic.
- **Replication** copies the whole dataset to another ZFS or Btrfs target.

**The ready backup job does not contain your files.** It stores the system and the state of the applications. Add a job of your own for the shares and personal folders, or use replication. Without one of them, losing the pool loses the photos. [Cloud sync](cloud-sync.md) copies a folder to a cloud, but it also copies every mistake and is no backup.

## Storage snapshots and replication

On ZFS, Sanoid owns snapshot retention of the snapshots it makes and optional Syncoid replication copies the dataset of the NAS and its child datasets to another ZFS target. On Btrfs, `nas-storage snapshot-due` maintains read-only snapshots under `.snapshots/` using the same retention schedule (`hourly`, `daily`, `weekly`, `monthly`, `yearly`), `nas-storage check snapshots` monitors their freshness for the NAS and for every subvolume below it, and `nas-storage replicate` streams incremental `btrfs send | btrfs receive` copies (locally to another filesystem or over SSH). A snapshot that you create in Cockpit stays until you delete it, and keeps the space of files deleted since. Users can download older versions of their own files from the snapshots, see [Previous versions](copyparty.md#previous-versions).

```nix
# ZFS example:
nas.zfsReplication = {
  enable = true;
  target = "backup@backup-nas:tank/replicas/nas";
};

# Btrfs example (absolute local path on another filesystem, or SSH root@host:/abs/path;
# create the target directory on the remote Btrfs filesystem first — plain btrfs receive over SSH requires root):
# target = "/mnt/replica/nas";
# target = "root@backup-nas:/srv/replicas/nas";
```

When replication is enabled, the **Operations** page of Cockpit offers **Replicate the snapshots now**, and the backup card on the overview shows the last result. A replica counts as an independent copy only when the last run succeeded within eight days. A target without a host name must be in another pool or filesystem than the one of the NAS; the replication fails otherwise.

On Btrfs, the target is a directory of a mounted Btrfs filesystem, such as `/mnt/backup/nas` or `root@backup-nas:/srv/replicas/nas`. Create it first. The replication refuses a directory that is in the pool of the NAS, also behind a link or at another mount point, and one whose disk is not mounted. Spaces and characters with a meaning for a shell are refused. Each run adds a read-only copy with the name `sync-…`. Btrfs copies one subvolume at a time, so the data of an application with its own subvolume is not in the copy of the NAS, but beside it: `/tank/apps/photos` goes to `children/apps/photos/sync-…` below the target. The replication fails and names the subvolume when one of them could not be copied. After an interruption, a writable `sync-…` directory without all data can stay on the target; the next copy does not build on it, and you can delete it. The NAS keeps the newest `sync-…` snapshot of each subvolume for each target, because the next copy holds only the changes since then. After you stop using a target, delete these snapshots below `/tank/.snapshots` and in the `.snapshots` directory of each subvolume.

Nothing on the NAS deletes old snapshots on the target, so the target fills up unless it does that itself. On ZFS, run Sanoid on the target with `autosnap = no` and `autoprune = yes` for the replica, and with the retention that you want; on Btrfs, prune old `sync-*` snapshots on the target separately.

## Set up the backup

Open **Hangar** in Cockpit while the NAS is unlocked. `nas.backup.enable` (on by default in `local.nix`) installs it with a ready job named **NAS**.

1. **Repositories → Add repository.** Choose where the backup goes: another server (SFTP, a REST server), a cloud (S3, B2, Azure, Google Cloud), any service that rclone knows, or a disk. For an rclone service use **Add a cloud destination** first. Use one repository per NAS: pruning old snapshots covers the whole repository, including snapshots from other machines in it.
2. Enter a password for the repository. **Write it down away from the NAS now.** Without it, the backup cannot be opened.
3. **Jobs → NAS → Edit.** Choose the repository and the schedule, turn the job on and save it.
4. Press **Back up now** and look at the result.

A repository in `/tank` or on the system disk is not a backup of that disk. The status says so, and `nas-doctor` reports it until a job stores the data elsewhere or a replica is current.

### What to keep outside the NAS

To restore on a new machine you need, on paper or in a password manager that does not run on this NAS:

- the address of each repository, and how you sign in to that place (the access key, or the name and password);
- the password of each repository;
- the KeePassXC database `NAS.kdbx` and its password.

The backup contains all of these, but you need them to open it. The health overview repeats this list as long as the backup is on, because the NAS cannot check it. The [Recovery runbook](../reference/project-RECOVERY.md#restore-the-system-state-from-restic) has the commands for a new machine. They need only Restic, not Hangar.

### Where the passwords are

Hangar and rclone see their secret files in `/etc/hangar/repos`, `/etc/hangar/buddy` and `/root/.config/rclone`. These files are on no disk. A small service keeps them in a KeePass database of its own, `/var/lib/nas-control-plane/backup-secrets/NAS-backup.kdbx`, and shows them only to `root` and only while the NAS is unlocked. While it is locked, these directories are empty and cannot be written.

The key of that database is the entry `backup-secrets-key` in the KeePassXC database of the NAS. To look into it on another computer, copy the file, and give KeePassXC the value of this entry as the password. The history of an entry keeps up to ten old versions, so a password that you replaced stays readable there.

If you replace the entry `backup-secrets-key`, the NAS can no longer open the database. Move `NAS-backup.kdbx` away, run `sudo nas-secrets activate`, and enter the repositories in Hangar again. The backups themselves are not affected.

### What the job NAS stores

The boot files, the configuration of the NAS, the machine and SSH identity, the KeePassXC databases, the state of Authentik, CopyParty, Syncthing, Caddy, monitoring, the VPN clients and the control state, and all data that an application declares for backup.

Before each run the job prepares this data. Restic then reads one directory, `/run/nas-backup/tree`, that shows everything read-only at its usual place:

- the databases of Authentik, Vaultwarden, CopyParty, Grafana and ntfy as fresh copies in `/var/lib/nas-backup/staging`;
- the data of an application as a snapshot or a dump, as [its backup setting](#what-a-backup-of-a-live-database-promises) says;
- a `nas-state` bundle of the control configuration (`control-state.tar.gz`) and a description of the backup (`recovery-set.json`): host, version, system generation, revision of the desired state, digests of its parts, the image that wrote the data of each application, and what it does not contain.

After the run the dumps and snapshots are removed. If one part cannot be prepared, the rest is still stored, but the run fails and names the missing part.

You may change the repository, the schedule, the retention and the name of the job. Keep its source `/run/nas-backup/tree` and its two hooks `nas-backup-tree prepare` and `nas-backup-tree check`. To store the same data in a second place, add a job with the same source and hooks and another repository. Two such jobs run one after the other.

Hangar owns `/etc/hangar` and the schedules. Nix puts the job NAS there once and never changes it again. If you delete the job, the next start brings the unused copy back.

### Add a job for your files

Create a job in Hangar with the source **Files and directories** and the directories, for example `/tank/shares` and `/tank/homes`. Restic reads them while they are in use, so a file that changes during the run is stored as it was when Restic read it. Do not store the live files of a database this way. On Btrfs, exclude `.snapshots`: each application with its own subvolume has its snapshots there, and the job would store all of them again. The job NAS already leaves them out.

Hangar can also run a command in a container and store its output. Use it for a container that you run yourself in Podman. For an application of the NAS use its [backup setting](#what-a-backup-of-a-live-database-promises) instead.

The hooks of a job are commands that run as `root`.

### When a job runs

Jobs run only while the NAS is unlocked. A lock stops a running job; that is not a failure, and the next run continues. A run that was missed while the NAS was locked or off starts after the unlock.

An update, a restore of the state and the setup never run at the same time as a backup. An update waits up to two hours for a running backup. A backup that comes due during an update waits and then runs.

### What Hangar cannot do here

Nix installs the tools and updates them with the NAS, so Hangar does not install or update anything. Its **Recovery** screen, which makes rescue images with ReaR, is turned off. The [Recovery runbook](../reference/project-RECOVERY.md) describes how to replace the system disk.

### Leftovers of an interrupted run

An application with `consistency: snapshot` is copied from a temporary snapshot named `nas-v2-restic-<time>-<process>`. The run writes the name to `/var/lib/nas-backup/runtime-state.json` before it takes the snapshot, so the next run removes it even after a power cut. If that file was lost, the next run finds such snapshots by their name on the datasets that an application lists for snapshot backups, and removes them. It never touches a snapshot with another name, another dataset or a replica.

A snapshot with a hold or a clone is not removed. The backup is still made, but the run fails and names the snapshot. Look at `zfs holds SNAPSHOT` and `zfs get clones SNAPSHOT`, then release the hold or remove the clone, or rename the snapshot to keep it. If the message says that the runtime state itself cannot be read, move `runtime-state.json` away and run the backup again: the search by name then does the cleaning.

### Append-only repository

An intruder with `root` on the appliance can delete every backup that the appliance can delete. To prevent that, use a repository that accepts new snapshots only, and prune it from another machine:

1. Run the repository server with deletion turned off, for example `rest-server --append-only --private-repos`. For S3, use a bucket with object lock and a key that has no delete permission.
2. Give the appliance credentials for that access only. Each run then stores its snapshot, and the status shows **Old backups: Not removed**, because the clean-up is refused. That is expected here.
3. On the other machine, use separate credentials with full access, and run `restic forget --prune --group-by host,paths --keep-daily 14 --keep-weekly 8 --keep-monthly 12 --keep-yearly 3` on a schedule. Look at the list of snapshots before you prune: an intruder can add snapshots, and `forget` keeps the newest ones.

Storage snapshots on the appliance do not replace this, because `root` can destroy them. For ZFS replication, let the target pull, or give the appliance `zfs allow` permissions without `destroy` on the target. For Btrfs replication, pull from the target or restrict the SSH target account so it can receive new snapshots without deleting older ones.

### Status in Cockpit

The **Backup** card on the Cockpit overview shows what `nas-backup-status status` reports, as separate observations:

- **Backup repository**: where the repository of the job is. *Off-pool* means a network backend or a local path outside the managed pool. *Same pool* is rollback storage only. *System disk* means the path is on the root filesystem; check that its intended disk is mounted. *Volatile* means a memory-backed filesystem such as `/run`. *Locked* means that the repositories cannot be read now. *Not configured* means that no job that is turned on stores the NAS. The address itself is never displayed.
- **Last backup**: what Hangar recorded for the last run into the current repository. A result for a previous repository is not shown. *Incomplete* means that a snapshot exists, but a part of the data is missing. *Stopped* means that a lock or a person ended the run.
- **Recent backup**: whether the last complete backup is new enough for the schedule of the job: three days for a daily job, eight for a weekly one, 32 for a monthly one. A finish time in the future counts as *Unknown*, because the clock was wrong then or is wrong now.
- **Old backups**: only shown when the clean-up of old snapshots failed.
- **Independent copy**: whether the repository, or a current replica, survives the loss of the managed pool and of the boot disk. A repository on the system disk or on this machine does not.
- **Backup clean-up**: only shown when an earlier run left a temporary snapshot or dump behind. *Blocked* means that the list of them cannot be read; the row says what to do.
- **Restore verification**: the last isolated restore and validation, on this host, of the latest snapshot of each job that stores the NAS. The card says when later backups are not yet verified.
- **User files**: whether a job of your own or a replication copies the shares and personal folders at all.
- **Backup job …**: the last run of a job that you added for other data.
- **Replication**: the target and the result of the last run, when replication is configured.
- **Restore on another host**: always *Not proven*. Only the boot-device replacement drill in the [Recovery runbook](../reference/project-RECOVERY.md) proves it.

`nas-backup-status status` gives the same answers for scripts in `evidence`: `configured`, `successful`, `current`, `independent`, `restoreVerified` and `replacementHostVerified`, each `yes`, `no` or `unknown`. Nothing that was not observed is `yes`, and `replacementHostVerified` is always `unknown`.

With more than one job that stores the NAS, all of them must be current, and one must be outside the pool and the boot disk.

Start a backup in Hangar, and a restore verification from **Operations**.

### Alerts

An alert is sent when a backup, a restore verification or a replication fails, when its result cannot be recorded, and once a day while `nas-doctor` finds a backup that is missing or too old, copies that exist only on the NAS itself, or a clean-up that is blocked. With monitoring enabled, `NasBackupScheduleStopped` also reports a timer that is not active for an hour:

1. Run `systemctl status hangar-backup@nas.timer`, with the name of the timer from the alert.
2. Start it with `sudo systemctl start`, and look at the journal if it stops again.
3. Run the job in Hangar and check the card.

All these timers and checks run only while the NAS is unlocked. A NAS that stays locked makes no backups and sends no alert about it; the missed run starts after the unlock.

*Not recorded* on a restore verification or a replication means that a run started and has no result: it still runs, or its result could not be written. Look at the status and the journal of its unit, then run it again.

## Buddy Backup

Two people who each have a NAS can keep an encrypted copy for each other. The other machine needs Hangar with Buddy Backup, and does not have to be a Nix-nas. Each direction is set up on its own, so you can also only store for someone, or only send.

You need a VPN that both machines are in, such as [NetBird or Tailscale](remote-access.md). The NAS accepts buddies on TCP port 28420 of its VPNs only, and only while it is unlocked and has a buddy or an open pairing code. The LAN and the internet never reach that port.

1. On the machine that stores the copies, open **Buddy Backup** in Hangar. Choose a folder on the pool, the space for all buddies, and the VPN address of the NAS. Then add your buddy and send them the code. It works once and for ten minutes.
2. On the machine that sends, enter the code. Both pages show the same digits. Compare them, for example on the phone, before you accept.
3. The buddy is now a repository in Hangar. Choose its password, keep it outside the NAS, and select the repository in a job. The job NAS stores the NAS itself. Your own files need [a job of their own](#add-a-job-for-your-files).

What the other machine can and cannot do:

- The data is encrypted before it leaves. Your buddy sees sizes and times, and no names or content.
- Files that a sender removes are held for 30 days, so a compromised sender cannot destroy older copies immediately. An intrusion that goes unnoticed for longer can.
- Your buddy can lose or delete the copy. Keep another backup that you control.

Warnings, such as an unusual removal, a buddy who sends nothing any more, or a full space, arrive like the other [alerts](observability.md). The first copy can take days over the internet; make it while both machines are in one place.

If your machine is lost, your buddy opens **Pair again** and gives you a new code. You then need only the password of the repository.

To switch Buddy Backup off, clear the setting in Hangar. Nothing listens or sends then, and the stored copies stay.

## State, cache and scratch data of an application

Sort what an application writes into three kinds, and give each its own place:

| Kind | Example | Where | Backup |
| --- | --- | --- | --- |
| State: lost if deleted | database, uploads, identity, keys | a storage resource with `stateClass: authoritative`, on its own dataset | `enabled: true` |
| Cache: can be made again | thumbnails, search index, downloaded models | a storage resource with `stateClass: cache` | cannot be enabled |
| Scratch: belongs to one run | sockets, locks, temporary files | `sandbox.tmpfs` | none; empty after each start |

Whatever the application writes elsewhere in its container is lost when the container is made again, and that happens at each start. Set the paths of the application so that nothing important lands there. Keep the ID of the service and of the resource when you change the image.

```yaml
schemaVersion: 3
storageResources:
  app-state:
    path: /tank/apps/example/state
    dataset: tank/nas/apps/example/state
    stateClass: authoritative
    backup: {enabled: true, consistency: snapshot}
  app-cache:
    path: /tank/apps/example/cache
    stateClass: cache
    backup: {enabled: false}
credentials:
  app-token: {path: /run/nas-secrets/example/token, required: true}
services:
  example:
    name: Example persistent application
    workload: {kind: daemon}
    runtime: {type: oci, image: registry.example.test/team/app:reviewed}
    network: {mode: isolated, outboundDefault: deny}
    storage:
      - {resource: app-state, mountPath: /state, access: write}
      - {resource: app-cache, mountPath: /cache, access: write}
    credentials:
      - {credential: app-token, use: file, mountPath: /run/secrets/token}
    sandbox:
      mode: strict
      tmpfs: [{path: /tmp, sizeBytes: 67108864}]
```

This is a pattern, not a recommendation of an image. Create the dataset and set the owner of its files yourself, for the user that the application runs as. The IDs on disk are those that the container sees, also in a backup and after a restore. `credentials` name files; the values come from KeePassXC.

### What a backup of a live database promises

`backup.consistency` decides what the backup holds:

| Value | The backup holds | Use it for |
| --- | --- | --- |
| `snapshot` | All files of the dataset at one instant, as after a crash of the application | A database that recovers from a crash, such as SQLite with its write-ahead log or PostgreSQL, with **all** its files on this one dataset |
| `native-dump` | What the dump job of the application wrote | Any database; the only choice when its files are on more than one dataset |
| `filesystem` | Each file as it was when Restic read it, not all at the same time | Files that do not change during the backup. **Not** a database that runs |

A snapshot does **not** promise:

- that a write is in it which the application had not committed. The application may still have held it in memory;
- that the data makes sense to the application, for example a database that refers to a file which was not written yet;
- that another version of the application can read it.

The VM test of the project kills a container during writes to an SQLite database in WAL mode, and restores a snapshot backup of that database. It fails if the database is damaged or lacks a write that SQLite had confirmed. This covers a crash of the processes. It does not cover a power failure, where the disks must also keep what they confirmed.

### Restore the data of an application

The NAS copies the data of the backup to a new place beside the present data, and then changes the desired state to name the new place. The present data is not touched.

1. Unlock the NAS. Restore the backup to an empty directory. Include the description of the backup, which names the version of the application:

   ```console
   sudo restic -r REPOSITORY --password-file /etc/hangar/repos/ID.key \
     restore latest:/run/nas-backup/tree --target /tank/restore \
     --include /tank/apps/example/state \
     --include /var/lib/nas-backup/staging/recovery-set.json
   ```

   `ID` is the repository ID in Hangar and `REPOSITORY` is its address, as shown under **Repositories**. An rclone repository also needs `RCLONE_CONFIG=/root/.config/rclone/rclone.conf` before `restic`. Restoring `latest:/run/nas-backup/tree` strips the `/run/nas-backup/tree` prefix, so files land directly under `/tank/restore` (for example `/tank/restore/tank/apps/example/state`). If you instead restore `latest` without `:/run/nas-backup/tree` (or restore through Hangar's **Logbook**), choose an empty target directory rather than the original location: files then land under `<target>/run/nas-backup/tree`, so pass that directory in the next steps.

2. Compare it with the application. This changes nothing:

   ```console
   sudo nas-managed-services-control review-data app-state /tank/restore
   ```

   `message` names the image that wrote the backup, the image that runs now, and the two revisions of the desired state when they differ.

3. Put the data in use:

   ```console
   sudo nas-managed-services-control restore-data app-state /tank/restore
   ```

   If the image differs or is not known, the command stops before it copies anything. Then either set the application to the image of the backup first, or add `--accept-mismatch` when you know that the present version can read the older data. The NAS does not convert a database; that is the task of the application. The name of an image such as `app:latest` proves nothing, so the NAS compares the build too. For a service of `systemd` or a virtual machine it cannot know the version.

4. Check the application. The command output names the previous data location. Remove that dataset, subvolume, or directory yourself once you no longer need it: on ZFS, check `zfs list` first and run `sudo zfs destroy -r DATASET`; on Btrfs, use `sudo btrfs subvolume delete SUBVOLUME`.

Instead of a restored backup you can pass a snapshot directory directly, such as `/tank/apps/example/state/.zfs/snapshot/NAME` on ZFS or the corresponding read-only snapshot under `.snapshots/` on Btrfs. Its image version is unknown, so `--accept-mismatch` is needed.

If the application does not start with the restored data, the NAS returns to the previous place by itself.

**After an interruption**, for example a power failure, the application has either the previous data or the complete restored data, never a mixture. This command says which:

```console
sudo nas-managed-services-control review-data
```

The next `restore-data` says it too, and first removes a copy that nothing uses. If the message says that the state is not applied yet, run `sudo nas-managed-services-control reconcile`.

These cases need work by hand:

- A resource with `consistency: native-dump`: import the dump with the tools of the application.
- A resource with one directory for each user, or one whose directory another resource also uses: copy the files yourself while the application is off.
- A path that is a mount point of its own: add its `dataset` to the resource first.

If you remove an application, its data and its credentials stay.

`nas-state` migrates control configuration, not these application databases. A
bundle restores only on a NAS with the same host name, the same application
settings registry, the same major and minor version, and the key that made it. For a new or renamed NAS, restore the backup of the job NAS instead.
Use Restic, storage replication (Syncoid or `btrfs send`/`receive`), or application-native recovery for bulk state; a
same-pool snapshot is not independent disaster recovery.

## Manual checks

```console
sudo systemctl start nas-storage-replication.service
sudo systemctl start hangar-backup@nas.service
```

Also verify the scheduled restore-check service. A backup is not considered proven merely because the backup command exited successfully; the restore verifier must be able to reconstruct the protected state in isolated scratch storage. `sudo nas-backup-status status` prints the same observations as the Cockpit card.

For disaster-recovery order and independent-storage requirements, use the [Recovery runbook](../reference/project-RECOVERY.md).

## The key of the state bundles

`nas-state` authenticates each bundle with HMAC-SHA256 and one shared key. That shows that a bundle was made with this key and was not changed since. It is not a signature: whoever has the key can make a bundle that this NAS accepts, and the check does not tell who made it. It also does not hide the content. A bundle made with `--include-sensitive` contains secrets in plain text; keep it as private as the KeePassXC database.

**Where it is.** The key is the entry `state-bundle-signing-key` in the KeePassXC database, 32 random bytes that `nas-secrets init` or the setup creates. While the NAS is unlocked, `/run/nas-secrets/state/bundle-signing-key` holds a copy that only `root` can read. It is on no other disk and in no bundle. So `root` on the unlocked NAS and everybody who can open a copy of the KeePassXC database can make a bundle.

**Without the key** every bundle is refused before any of its content is extracted, including the automatic rollback bundles. To recover, restore the KeePassXC database from its offline copy or from the Restic backup, and run `sudo nas-secrets activate`. If the database is lost, the bundles are lost with it: use the files in the Restic backup instead.

**Replace the key** when somebody else could have read it. Do it while no restore and no update is unfinished, because their rollback bundles need the old key:

1. Rename the old entry, so that its value is kept:

   ```bash
   sudo keepassxc-cli edit --title state-bundle-key-until-2027-01 \
     /var/lib/nas-control-plane/nas-secrets/NAS.kdbx '/NixOS NAS/state-bundle-signing-key'
   ```

   The paths are `nas.secrets.keepassDatabase` and `nas.secrets.keepassGroup`; add `--key-file` when a key file is configured.
2. Run `sudo nas-secrets init`, which creates the missing entry, and `sudo nas-secrets activate`, which restarts the protected services.
3. Make a new bundle with `nas-state export` and check it with `nas-state validate`. Update the offline copy of the KeePassXC database.
4. Delete the old bundles and `/var/lib/nas-state/rollback-*.tar.gz`, unless you need one of them.

The NAS uses exactly one key and refuses bundles of the old one. To open an old bundle that you trust, put the old value back into the entry, activate, restore the bundle, and then return to the new key. If the old key leaked, do not do that with a bundle that left your hands.

## Interrupted control-configuration restore

A failed automatic rollback or an interrupted `nas-state restore` blocks further
restores. Inspect `/var/lib/nas-state/restore-operation.json` from a local
administrator console or recovery SSH session (use `NAS_STATE_RESTORE_JOURNAL` if overridden). Preserve the journal, its `rollbackBundle`, the
[key of the state bundles](#the-key-of-the-state-bundles) and `/var/lib/nas-update/journal.json`. `nas-state prune-rollbacks` pins the
rollback named by an unresolved journal regardless of retention count or age.
An unreadable or unrecognized journal stops restore and pruning for inspection.

Review `status`, `unitSnapshot`, `primaryError`, `rollbackError` and `outcome`.
`outcome` separates four facts: `committed` (the bundle is in effect), `rollback`
(`none`, `attempted` or `confirmed`; confirmed means the previous state was read
back and compared), `cleanupComplete` and `recoveryRequired`. A restore whose
clean-up failed is complete and is not rolled back: the command succeeds and
prints a warning that names what remains. The next restore removes a leftover
work directory by itself. The authorities are replaced one after the other, so
a power cut during a restore can leave some replaced and some not; the journal
then blocks further restores. An interrupted
`preparing` or `capturing-rollback` phase changed nothing and does not block a
further restore; `capturing-rollback` may name an incomplete bundle. Validate the rollback with `nas-state validate` before using
it. Later phases may have stopped services or partially applied state. Repair
configuration and restore the recorded service state using the recovery plane,
then verify application health. Acknowledgement itself performs no repair.

After completing manual recovery, archive the evidence and release the restore
block with the exact `restoreId` from the journal and the current hostname:

```bash
sudo nas-state acknowledge-recovery --restore-id <restoreId> --confirm-host <hostname>
```

This saves the original journal under `restore-recovery/<restoreId>.json` beside
the active journal before marking recovery acknowledged. Subsequent restores
start a fresh record. Acknowledgement releases the retention pin, so copy any
rollback you still need to a private directory outside the automatic rollback
root **before** acknowledging. To recover by replaying that copy, validate it,
review its diff, ensure out-of-band access and safe service state, acknowledge
the reviewed interruption, then use the ordinary guarded `nas-state restore`
command against the copy with the required hostname, sensitive, absence and
network acknowledgements. Verify application health afterward. Do not delete
the journal to bypass recovery, or acknowledge a failed update without also
following its update recovery procedure.
