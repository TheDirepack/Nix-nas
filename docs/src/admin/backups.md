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

Each backup also holds a `nas-state` bundle of the control configuration (`control-state.tar.gz`) and a description of itself (`recovery-set.json`): host, version, system generation, revision of the desired state, digests of its parts, and what it does not contain. The restore verification compares the restored parts with these digests. If the bundle or the description cannot be made, the rest is still stored, but the unit fails and names the missing part. The backup waits up to 30 minutes for another operation of the NAS before it gives up on the bundle.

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

**Migrating from `nas.backup.remote.*`.** These options are retired, and evaluation stops until you remove them:

- `remote.enable`, `remote.provider` and `remote.rcloneRemote`: write the repository to the file above. The old default was `rclone:<rcloneRemote>`, or `rclone:<provider>:nas-backup` when `rcloneRemote` was empty.
- `remote.scope`: delete it. It never limited what was backed up.
- `remote.rcloneConfigFile`: still accepted, with a warning, as `nas.backup.rcloneConfigFile`. It is valid only with `repositoryFile`.

Remove any top-level `backup` block from the desired-state files. Set the Restic repository in the Nix configuration with `nas.backup.repositoryFile`.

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
record is outstanding. An outstanding legacy start record without a run
identifier cannot be matched safely and reports *Not recorded*, even if an older
success exists. Inspect the unit status and journal, then run the backup or
verification again through **Operations** to obtain a newly correlated result.

## Durable OCI application state

Keep the V2 service ID stable when replacing an image. Store the application's
logical identity, database, tasks and workspaces in an explicit authoritative
storage attachment, not its container writable layer. Separate rebuildable
cache from that state and put temporary sockets, display locks and scratch
files on tmpfs. For example, adapt this desired-state pattern to an approved
image and configure that application's native state/cache paths:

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

This is a configuration pattern, not a runnable image recommendation. Provision
the datasets/directories and set ownership for the **actual** runtime UID/GID
before activation. Declaring a resource does not create its dataset or prove
rootless/user-namespace isolation. Keep credential values in KeePass-managed
runtime secrets; the YAML records references only. Backup metadata selects the
existing backup machinery; it does not make an arbitrary live database safe.

For a recovery drill:

1. Unlock the NAS manually and confirm the exact dataset, mounts, service ID,
   image version and credential references. Preserve the current desired-state
   document using the normal configuration backup.
2. Use the application's native online backup for a live SQLite/WAL database,
   or stop **every** writer before taking a ZFS snapshot of its dedicated data
   dataset. Do not copy a live `.db` file alone or omit its WAL. A filesystem
   consistency check is not proof of logical application consistency.
3. Preserve the current data and a safety snapshot. Prefer restoring/cloning
   the selected recovery point to a separate dataset first. With writers still
   stopped, verify ownership/modes and use the existing revision-checked V2
   editor to point the **same** resource/service at the restored data. Keep the
   credential attachment intact; do not restore obsolete tokens over a revoked
   credential.
4. Start the app with a schema-compatible image and run its integrity and
   application-level checks. Compare identity, task/workspace records and the
   mounted credential source. If migration or startup fails, keep both datasets,
   inspect the unit journal, and return the resource to the retained dataset
   with its compatible image. An image rollback does not undo a database migration.
5. Remove/archive only the V2 definition when retaining data. Inspect retained
   datasets and independent backups separately; do not repurpose another
   application's data or destroy it as part of definition cleanup.

`nas-state` migrates control configuration, not these application databases. A
bundle restores only on a NAS with the same host name, the same application
settings registry, the same major and minor version, and the key that made it. For a new or renamed NAS, restore the Restic backup instead.
Use Restic, ZFS replication or application-native recovery for bulk state; a
same-pool snapshot is not independent disaster recovery. GUI display sockets,
viewer streams, input state and temporary session tokens are recreated, not
restored as durable application identity. Creator-scoped delegated lifecycle
and cross-creator data restrictions are not implemented by this pattern.

## Migrating pre-tag Restic snapshots

The managed `nas-boot-system` profile selects its Restic parent by `host,tags` and applies retention only to snapshots carrying the `nas-boot-system` tag. Snapshots written before that tag existed are untagged, so `forget` skips them and `prune` cannot reclaim their data. Account for them before deploying the tag-filtered profile; a fresh installation has nothing to migrate.

Run these commands with the configured `nas.backup.passwordFile` and repository: `--repository-file` when `nas.backup.repositoryFile` is set, otherwise `--repo` with `nas.backup.localRepository`, which defaults to `<nas.zfsRoot>/backups/restic-system`. The examples use the local repository and the current `keep-*` policy.

List the untagged snapshots belonging to this job. Every `nas-boot-system` snapshot includes `/boot`, so the path filter scopes these commands to this profile:

```console
sudo RESTIC_PASSWORD_FILE=/path/to/restic-password \
  restic --repo /tank/backups/restic-system snapshots --path /boot --json \
  | jq -r '.[] | select((.tags // []) | index("nas-boot-system") | not) | "\(.short_id // .id) \(.hostname) \(.time)"'
```

Validate the future retention selection with the profile's grouping, tag, and `keep-*` values:

```console
sudo RESTIC_PASSWORD_FILE=/path/to/restic-password \
  restic --repo /tank/backups/restic-system forget --dry-run \
    --group-by host,tags --tag nas-boot-system \
    --keep-daily 14 --keep-weekly 8 --keep-monthly 12 --keep-yearly 3
```

The dry run must list only `nas-boot-system` snapshots. Untagged snapshots stay outside that selection until they are retagged.

Adopt them into the profile group:

```console
sudo RESTIC_PASSWORD_FILE=/path/to/restic-password \
  restic --repo /tank/backups/restic-system tag \
    --path /boot --tag '' --add nas-boot-system
```

`restic tag` rewrites snapshot metadata only; it moves no data and needs no prune. Confirm no untagged snapshots remain, then rerun the dry run above to see the migrated snapshots inside the retention selection:

```console
sudo RESTIC_PASSWORD_FILE=/path/to/restic-password \
  restic --repo /tank/backups/restic-system snapshots --path /boot --json \
  | jq '[.[] | select((.tags // []) | index("nas-boot-system") | not)] | length'
```

The count must be `0`. If the repository is shared with other Restic jobs that also back up `/boot`, do not use the path filter above; pass the exact snapshot IDs from the first listing to `restic tag` and verify each one.

To discard the legacy snapshots instead of adopting them, pass their IDs to `restic forget`; the next successful profile run prunes the unreferenced data because the profile sets `prune = true`. Pruning takes the repository lock and cannot be undone, so keep it outside the backup window.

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
