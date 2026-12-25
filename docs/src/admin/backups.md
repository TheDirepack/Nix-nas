# Snapshots, replication, and backups

The appliance uses separate tools for separate recovery jobs. Do not treat a same-pool snapshot or backup as protection from loss of that pool.

**The Restic job does not contain your files.** It saves the system and the state of the applications. The shares and personal folders are protected only by ZFS: by the redundancy of the pool, by snapshots, and by replication to another machine or pool. If you only set up Restic, losing the pool loses the photos. [Cloud sync](cloud-sync.md) copies a folder to a cloud, but it also copies every mistake and is no backup.

## ZFS snapshots and replication

Sanoid owns snapshot retention of the snapshots it makes. A snapshot that you create in Cockpit stays until you delete it, and keeps the space of files deleted since. Optional Syncoid replication copies `nas.zfsDataset` and child datasets to another ZFS target.

```nix
nas.zfsReplication = {
  enable = true;
  target = "backup@backup-nas:tank/replicas/nas";
};
```

When replication is enabled, the **Operations** page of Cockpit offers **Replicate ZFS now**, and the backup card on the overview shows the last result. A replica counts as an independent copy only when the last run succeeded within eight days. A target without a host name must be in another pool than `nas.zfsPool`.

## Boot and appliance-state backup

The Restic job `nas-boot-system` protects boot/system recovery material and selected mutable service state, including machine identity, Nix configuration, KeePass, Authentik, CopyParty databases/configuration, Syncthing identity, and NAS control state.

If no external repository is configured, the default repository is `<nas.zfsRoot>/backups/restic-system`. That helps against accidental changes and can itself be replicated with ZFS. It does **not** protect against losing the same pool. With encryption, which is the default, it does not help after losing the system disk either: the repository is inside the encrypted dataset, and the only copy of its key is in the KeePassXC database on that disk. Keep a copy of that file elsewhere, or use a repository outside the pool.

CopyParty SQLite databases are staged with online backups instead of copying the entire live state tree, which also contains the mounted NAS data hierarchy.

The databases of Authentik and Vaultwarden are dumped the same way before Restic runs, and the dumps are removed after the run.

Each backup also holds a `nas-state` bundle of the control configuration (`control-state.tar.gz`) and a description of itself (`recovery-set.json`): host, version, system generation, revision of the desired state, digests of its parts, the image that wrote the data of each application, and what it does not contain. The restore verification compares the restored parts with these digests. If the bundle or the description cannot be made, the rest is still stored, but the unit fails and names the missing part. The backup waits up to 30 minutes for another operation of the NAS before it gives up on the bundle.

The [Recovery runbook](../reference/project-RECOVERY.md#the-recovery-set) lists what you need after which failure and how much can be lost.

#### Leftovers of an interrupted run

An application with `consistency: zfs-snapshot` is copied from a temporary snapshot named `nas-v2-restic-<time>-<process>`. The run writes the name to `/var/lib/nas-backup/runtime-state.json` before it takes the snapshot, so the next run removes it even after a power cut. If that file was lost, the next run finds such snapshots by their name on the datasets that an application lists for snapshot backups, and removes them. It never touches a snapshot with another name, another dataset or a replica.

A snapshot with a hold or a clone is not removed. The backup is still made, but the unit fails and names the snapshot. Look at `zfs holds SNAPSHOT` and `zfs get clones SNAPSHOT`, then release the hold or remove the clone, or rename the snapshot to keep it. If the message says that the runtime state itself cannot be read, move `runtime-state.json` away and run the backup again: the search by name then does the cleaning.

### Off-pool repository

Restic reads the repository from `nas.backup.repositoryFile`, a root-owned `0600` file holding one repository string. The boot check warns about the file, and a `nas.backup.rcloneConfigFile`, unless root owns them and they grant no group or other access. It also warns about a repository on the managed pool, a memory-backed filesystem, or a filesystem it cannot identify, a network backend whose endpoint is this host (loopback, a local address or hostname, or `rclone:local:`), and a backend with no destination. The warning is in the journal; a backup that cannot run fails and raises an alert. Any Restic backend works, including `sftp:`, `rest:`, `s3:`, `b2:` and `rclone:<remote>:<path>`. Keep the file out of Git and the Nix store, because a repository string can contain credentials.

```nix
nas.backup = {
  enable = true;
  passwordFile = "/var/lib/nas-backup/restic-password";
  repositoryFile = "/var/lib/nas-backup/restic-repository"; # contains e.g. rclone:gdrive:nas-backup
  rcloneConfigFile = "/var/lib/nas-backup/rclone.conf";     # only for rclone: repositories
};
```

Create the files once, as root:

```console
sudo install -d -m 0700 /var/lib/nas-backup
sudo sh -c 'umask 077; head -c 32 /dev/urandom | base64 > /var/lib/nas-backup/restic-password'
sudo sh -c 'umask 077; cat > /var/lib/nas-backup/restic-repository'   # type the repository, Enter, Ctrl-D
sudo rclone config --config /var/lib/nas-backup/rclone.conf           # only for rclone: repositories
```

The first backup creates the repository. The [Recovery runbook](../reference/project-RECOVERY.md#restore-the-system-state-from-restic) has the commands to restore from it.

Do not keep these files in `/run`: it is empty after every boot. A backup whose password or repository file is missing fails and raises an alert. Keep a copy of the password away from the appliance, because the backup cannot be opened without it.

The job always backs up its complete profile. There is no partial or "config-only" mode.

### Append-only repository

An intruder with `root` on the appliance can delete every backup that the appliance can delete. To prevent that, use a repository that accepts new snapshots only, and prune it from another machine:

1. Run the repository server with deletion turned off, for example `rest-server --append-only --private-repos`. For S3, use a bucket with object lock and a key that has no delete permission.
2. Give the appliance credentials for that access only, and set `nas.backup.prune = false`. The appliance then never removes snapshots; without this setting the backup fails when it tries to prune.
3. On the other machine, use separate credentials with full access, and run `restic forget --prune --group-by host,tags --tag nas-boot-system --keep-daily 14 --keep-weekly 8 --keep-monthly 12 --keep-yearly 3` on a schedule. Look at the list of snapshots before you prune: an intruder can add snapshots, and `forget` keeps the newest ones.

ZFS snapshots on the appliance do not replace this, because `root` can destroy them. For replication, let the target pull, or give the appliance `zfs allow` permissions without `destroy` on the target.

### Status in Cockpit

The **Backup** card on the Cockpit overview shows what `nas-backup-status status` reports, as separate observations:

- **Restic repository**: where the configured repository is. *Off-pool* means a network backend or a local path outside the managed pool. *Same pool* is rollback storage only. *System disk* means the path is on the root filesystem; check that its intended disk is mounted. *Volatile* means a memory-backed filesystem such as `/run`. The repository string itself is never displayed.
- **Last backup**: the result systemd recorded for the last `nas-boot-system` run against the current repository. A result recorded for a previous repository is not shown. *Not recorded* means a run started and has no result yet: it is still running, or its result could not be written. A failed recording also sends an alert.
- **Recent backup**: whether that run succeeded within the last three days. A finish time in the future counts as *Unknown*, because the clock was wrong then or is wrong now.
- **Independent copy**: whether the repository, or a current replica, survives the loss of the managed pool and of the boot disk. A repository on the system disk or on this machine does not.
- **Backup clean-up**: only shown when an earlier run left a temporary snapshot or dump behind. *Blocked* means that the list of them cannot be read; the row says what to do.
- **Restore verification**: the last isolated restore and validation, on this host, of the snapshot that was latest when verification started. The card says when later backups are not yet verified.
- **User files**: whether the shares and personal folders have a copy at all. Restic does not save them; only replication does. The row appears while no replication is configured.
- **ZFS replication**: the target and the result of the last run, when replication is configured.
- **Restore on another host**: always *Not proven*. Only the boot-device replacement drill in the [Recovery runbook](../reference/project-RECOVERY.md) proves it.

`nas-backup-status status` gives the same answers for scripts in `evidence`: `configured`, `successful`, `current`, `independent`, `restoreVerified` and `replacementHostVerified`, each `yes`, `no` or `unknown`. Nothing that was not observed is `yes`, and `replacementHostVerified` is always `unknown`.

Start a backup or restore verification from **Operations**.

### Alerts

An alert is sent when a backup, a restore verification or a replication fails, when its result cannot be recorded, and once a day while `nas-doctor` finds no backup within three days or a clean-up that is blocked. With monitoring enabled, `NasBackupScheduleStopped` also reports a timer that is not active for an hour:

1. Run `systemctl status restic-backups-nas-boot-system.timer`, with the name of the timer from the alert.
2. Start it with `sudo systemctl start`, and look at the journal if it stops again.
3. Run the backup from **Operations** and check the card.

All these timers and checks run only while the NAS is unlocked. A NAS that stays locked makes no backups and sends no alert about it; the missed run starts after the unlock.

Each new run has a unique identifier linking its start and result, so a rapid
retry or a clock correction cannot make an earlier success stand in for it.
A completed result remains usable if interruption leaves its matching start
record behind. Older results remain visible for their repository when no start
record is outstanding. An outstanding start record without a run
identifier cannot be matched safely and reports *Not recorded*, even if an older
success exists. Inspect the unit status and journal, then run the backup or
verification again through **Operations** to obtain a newly correlated result.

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
    backup: {enabled: true, consistency: zfs-snapshot}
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
| `zfs-snapshot` | All files of the dataset at one instant, as after a crash of the application | A database that recovers from a crash, such as SQLite with its write-ahead log or PostgreSQL, with **all** its files on this one dataset |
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
   sudo restic-nas-boot-system restore latest --target /tank/restore \
     --include /tank/apps/example/state \
     --include /var/lib/nas-backup/staging/recovery-set.json
   ```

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

4. Check the application. The answer of the command names the place of the previous data. Remove that dataset or directory yourself when you no longer need it. For a dataset look with `zfs list` first, then use `sudo zfs destroy -r DATASET`.

Instead of a restored backup you can name a directory with the data itself, such as `/tank/apps/example/state/.zfs/snapshot/NAME`. Its version is not known, so `--accept-mismatch` is needed.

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
settings registry, the same major and minor version, and the key that made it. For a new or renamed NAS, restore the Restic backup instead.
Use Restic, ZFS replication or application-native recovery for bulk state; a
same-pool snapshot is not independent disaster recovery.

## Manual checks

```console
sudo systemctl start nas-syncoid.service
sudo systemctl start restic-backups-nas-boot-system.service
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
