# Recovery runbook

This runbook assumes the operator has the independent KeePassXC database password, the recorded `networking.hostId`, the repository or a verified release archive, and current backups. Never run a destructive disk command against unidentified drives. For a concise CLI cheat sheet covering routine console diagnostics and maintenance, see the [Operator command index](operations.md).

## Recovery records to keep offline

Record and update these after every storage or identity change:

- `networking.hostId` and NAS hostname;
- boot-disk and pool member `/dev/disk/by-id/...` paths;
- exact pool backend (ZFS or Btrfs), topology, `ashift` (ZFS), feature flags, dataset or subvolume hierarchy, mountpoints, encryption roots or LUKS2 member UUIDs, and key fingerprints;
- a copy of the KeePassXC database file itself (`/var/lib/nas-control-plane/nas-secrets/NAS.kdbx`), of its key file when one is configured, and of its password. **Download a copy** on the Operations page of Cockpit gives you the file. The file on the system disk is the only copy of the storage key: without another copy, losing the system disk loses the whole encrypted pool;
- the raw storage key as a second way in: `sudo nas-storage export-recovery-key /root/storage-recovery-key`, then move the file to the offline medium and delete it from the NAS. Whoever has it can read the pool;
- on encrypted Btrfs pools, an off-host copy of `/var/lib/nas-storage/layout.json` and the compressed LUKS2 headers under `/var/lib/nas-storage/luks-headers/<pool>/<uuid>.hdr.gz` (included in system backups; losing all LUKS2 headers makes an encrypted Btrfs member unreadable even with the storage key);
- for each backup repository its address, its password, and how to sign in to the place where it is (access key, or name and password). They are in `NAS-backup.kdbx`, which you cannot get out of the backup without them;
- latest successful backup snapshot IDs and repository access procedure;
- Authentik hostname, bootstrap email, provider/application names, outpost assignment, and MFA recovery material;
- Syncthing local device ID and the location of its backed-up config directory.

The `installation/` directory contains a destructive fresh-install Disko example and a pool-layout worksheet. They are specifications for recovery, not runtime modules.

## The recovery set

Four parts together rebuild the appliance. None of them replaces another:

1. **The offline records** above: the KeePassXC database with its password, the raw storage key (and LUKS2 header backups on encrypted Btrfs), `networking.hostId`, the pool layout, and the address, password and sign-in of the backup repository. No backup job makes these copies.
2. **The backup of the job NAS** of Hangar in a repository that survives the failure: configuration, identities, the KeePassXC database, database dumps and the state of the applications that declare a backup.
3. **The data pool or its replica**: shares, personal folders and all other application data. They are not in Restic.
4. **The configuration repository or a verified release**, from which Nix builds the system again. The backup holds the configuration, not the packages, so the rebuild needs the network or a cache.

Each Restic backup describes itself in two files under the staging directory (`/var/lib/nas-backup/staging`):

- `recovery-set.json` names the host, its host ID, the version, the system generation, the revision of the desired state, each part with a digest, the copy of each application with the images that wrote it, and what is not included. The digests cover the state bundle, the database dumps and the KeePassXC database. The restore verification compares them with the restored files.
- `control-state.tar.gz` is a `nas-state` bundle of the control configuration, made and validated in the same run. It contains secrets.

The digests show that a restored file is the one that was backed up. They do not show who made it: whoever can write to the repository can replace a file and its digest.

### What to use after which failure

| Failure | Needed | Newest possible state | Tested by |
|---|---|---|---|
| A file was deleted or overwritten | A storage snapshot (ZFS or Btrfs) on the NAS | The last hourly snapshot | Automated test of a snapshot rollback |
| A wrong setting | A `nas-state` bundle and the key that made it | The last export; `control-state.tar.gz` is as old as the backup | Automated tests on the same host |
| Broken system generation | The previous generation | No loss, but a database that was migrated needs its dump | Automated test of a rollback to the previous generation |
| One pool disk, with redundancy | A new disk | No loss | Not tested by the project |
| System disk | Offline records and a Restic repository that opens without that disk; the pool keeps the files | System and identities: the last backup. Files on the pool: no loss | Not tested by the project; practice it |
| The whole pool | The raw storage key (if encrypted) and a replica | Files and application data: the last replication. Vaultwarden and the databases with a dump: the last backup outside the pool, if newer | Not tested by the project; practice it |
| The whole machine | Everything above, away from the machine | The last backup and the last replication | Not tested by the project; practice it |
| Lost KeePassXC database, NAS still unlocked | Its copy in the offline records or in Restic | The last copy; newer passwords are lost | Not tested by the project |
| Password of the KeePassXC database lost | The raw storage key opens the pool; the other secrets must be made again | Files: no loss | Not tested by the project |
| Intruder with `root` | An append-only repository and a replica that the NAS cannot delete | The last copy made before the intrusion | Not tested by the project |

**How much can be lost.** With the default schedules, a backup and a replication each run once a day, so up to about a day of changes is lost, plus the delay of the timer and the run itself. This holds only while the runs succeed and the NAS is unlocked: a locked NAS makes neither. The card shows a backup as recent for three days and a replica as current for eight days, so an outage can cost that much before the card changes. Without replication there is no copy of the files at all, and losing the pool loses them.

**How long it takes.** The project gives no time, because none was measured. It depends on the amount of data, the connection to the copies, new hardware and the build of the system. Measure it in your restore drill and write it down.

## First response

Network-affecting `nas-state restore` rejects changed NetworkManager/firewall
configuration unless `--allow-network-disconnect` is explicitly supplied. Confirm
a working local console, hardware KVM, or another recovery path independent of
the network and firewall being restored before supplying it. The flag acknowledges
the risk; it does not arm a timed connectivity rollback.

1. Stop writes if the failure may involve storage corruption:

   ```bash
   sudo systemctl stop nas-protected-services.target
   sudo zpool status -v
   ```

2. Capture diagnostics before changing anything:

   ```bash
   sudo zpool status -v > /tmp/zpool-status.txt
   sudo journalctl -b -p warning..alert > /tmp/boot-warnings.txt
   sudo nixos-rebuild list-generations > /tmp/nixos-generations.txt
   ```

3. Confirm drive identities with `ls -l /dev/disk/by-id/` and SMART data. Do not rely on `/dev/sdX` ordering.

## Boot-device failure with an intact data pool

1. Boot a NixOS installer matching the machine architecture.
2. Clone the project to `/etc/nixos/nixos-nas` of the target root, as in the [manual installation](../src/admin/installation.md#manual-installation-for-advanced-users).
3. Restore `/etc/nixos/machine` with `hardware-configuration.nix`, `local.nix`, and the exact recorded `networking.hostId`.
4. Partition/format only the replacement boot disk. The example in `installation/disko-os-disk-example.nix` is destructive and must contain the exact replacement `/dev/disk/by-id/...` path before use.
5. Import or prepare the existing pool without formatting or mounting any data disk:

   **ZFS:**

   ```bash
   sudo zpool import
   sudo zpool import -N -f tank
   sudo zpool status -v tank
   ```

   **Btrfs:**

   While the pool is still locked, confirm every physical member by stable `/dev/disk/by-id/...` path and, for an encrypted pool, check each member's LUKS2 label and UUID against `/var/lib/nas-storage/layout.json` (intact LUKS2 members still carry their own headers; off-host copies in `/var/lib/nas-storage/luks-headers/` are needed only when a header is damaged):

   ```bash
   ls -l /dev/disk/by-id/
   sudo blkid -t TYPE=crypto_LUKS
   ```

   For an unencrypted Btrfs pool, you can inspect the pool immediately with `sudo btrfs filesystem show`. For an encrypted Btrfs pool, Btrfs superblocks are hidden until the LUKS2 mappings open; inspect the pool with `sudo btrfs filesystem show /tank` after `sudo nas-secrets activate` succeeds in step 10.

   Replace `tank` with the name of your pool, which is `NAS_STORAGE_POOL` in `/var/lib/nas-storage/choice.env` of the old system disk or of the backup (`NAS_STORAGE_BACKEND` records `zfs` or `btrfs`). The entry `storage-layout` of the KeePassXC database also names the pool, its dataset, and the model and serial number of each disk, so you can check that no disk is missing. For ZFS, omit `-f` unless the previous host failed to export cleanly and the pool identity has been verified.

6. Mount the target root and boot filesystems.
7. Before you install, restore the system state into the target root as described in [Restore the system state from Restic](#restore-the-system-state-from-restic). Do this first: `nixos-install` gives the recovery account the password from `/var/lib/nas/recovery-password-hash` only when it creates the account. Without the file the account has no password, and `sudo` refuses it. The state also includes `/var/lib/nas-setup`, which tells the NAS that setup is complete, and `/var/lib/nas-storage`, which names its pool. Without it the NAS opens the setup wizard. The wizard refuses the pool of the old system, but do not run it: it is for a new NAS. Then install with the `nixos-install` command of the manual installation, which names both directories.
8. Reboot and sign in on the console or over SSH with the recovery account. The NAS starts locked, and `/unlock/` cannot be used yet: the new Authentik database has no users.
9. Restore the Authentik database as described in [Authentik PostgreSQL and media restore](#authentik-postgresql-and-media-restore). The dump is on the system disk, so this works while the NAS is locked.
10. Run `sudo nas-secrets activate` on the console. This first unlock also renews the token that the sign-in page needs. From now on `/unlock/` works.
11. Restore the databases of the other applications.

A pool that must be read before the system state is back can be opened with the offline recovery key:

```bash
sudo zfs load-key -L file:///path/to/zfs-recovery-key tank/nas
sudo zfs mount -a
```

## Restore the system state from Restic

The repository must be reachable without the old system. A repository inside the encrypted dataset opens only with the ZFS key, so it is of no use when the only copy of the key was on the lost disk.

1. Write the password and the repository string to private files:

   ```bash
   umask 077
   mkdir -p /root/restore
   cat > /root/restore/password      # paste the password, then Ctrl-D
   cat > /root/restore/repository    # for example rest:https://user:password@backup.example/nas/
   ```

   An `rclone:` repository also needs its `rclone.conf`; name it in `RCLONE_CONFIG`.

2. Find the last complete snapshot and restore it to an empty directory. Because `restic snapshots` also lists incomplete snapshots from interrupted or partial runs, avoid `latest` unless you verify it is complete. When the Hangar run record is still accessible on the NAS (for example `/var/lib/hangar/state/nas.json`), read its `last_complete.snapshot` field first; otherwise inspect the snapshot list and verify `/root/restore/files/var/lib/nas-backup/staging/recovery-set.json` after restore:

   ```bash
   # If the Hangar run record is still available:
   sudo jq -r '.last_complete.snapshot' /var/lib/hangar/state/nas.json

   restic --repository-file /root/restore/repository --password-file /root/restore/password \
     snapshots --path /run/nas-backup/tree
   restic --repository-file /root/restore/repository --password-file /root/restore/password \
     restore SNAPSHOT_ID:/run/nas-backup/tree --path /run/nas-backup/tree --target /root/restore/files
   ```

   Replace `SNAPSHOT_ID` with `last_complete.snapshot` (or the verified complete snapshot ID from the listing above). This needs only Restic, not Hangar. When the repository holds more than one machine, add `--host NAME`.

3. Compare the files with the new system, then copy what it needs to the target root, keeping owners and modes (`cp -a`). At least `/var/lib/nas/recovery-password-hash`, `/var/lib/nas-control-plane/nas-secrets`, `/var/lib/nas-control-plane/backup-secrets`, `/etc/hangar`, `/var/lib/nas-setup`, `/var/lib/nas-storage`, `/etc/machine-id`, `/etc/ssh`, `/var/lib/nixos`, `/var/lib/caddy` and the configuration directory belong there. Do not copy `/etc/passwd`: NixOS writes it. The administrator that setup created is therefore missing on the new system: sign in with the recovery account. After the first unlock, `sudo nas-setup account apply --username NAME --administrator --set-password`, with the name of that administrator, creates its login on the console and over SSH again and sets the password for both logins.

4. The databases are dumps under the staging directory (`/var/lib/nas-backup/staging`). Restore the Authentik database before the first unlock and the others after it, as described for each application below.

After the first unlock, Hangar has its repositories, passwords, jobs and schedules back. Until the old machine is out of use, turn the jobs off on one of the two, so that they do not write to the same repository.

User files are in this repository only when you added a job for them. Otherwise they are on the data pool and in its replica.

## Replace a failed disk

The page **Disks** in Cockpit does steps 1 to 5 after a review ([Replace, add, and test disks](../src/admin/disks.md)). Use the commands when Cockpit is not available. Unlike the page, they do not check that the new disk is the one you mean.

1. Find the disk. `sudo zpool status -v tank` names the member; `ls -l /dev/disk/by-id/` and the serial number on the label identify the drive.
2. A disk that still answers can be taken out of use first: `sudo zpool offline tank OLD_MEMBER`. Do this only when the layout has redundancy left.
3. Replace the drive. The new one must be at least as large. Check with `lsblk` that it is empty, because the next command overwrites it.
4. Start the replacement, with the member name exactly as `zpool status` shows it:

   ```bash
   sudo zpool replace tank OLD_MEMBER /dev/disk/by-id/NEW_DISK
   ```

5. Follow the resilver with `zpool status`. The pool stays usable and has less redundancy until it ends. Do not restart or replace another disk meanwhile.
6. Afterwards the pool must be `ONLINE` without errors. Then run `sudo systemctl start nas-storage-manual-scrub.service` and update the offline records.

If the drive only lost its connection, reconnect it and run `sudo zpool online tank MEMBER`, then `sudo zpool clear tank`. A single-disk or striped pool cannot be repaired this way: restore it from the replica.

## Complete host replacement

1. Verify firmware mode, controller mode, drive cabling, and stable `/dev/disk/by-id/...` names.
2. Reuse the recorded host ID. ZFS host identity must remain stable.
3. Recreate only the operating-system disk from the installation specification.
4. Prepare the existing data pool without formatting it:
   - **ZFS:** import with `zpool import -N`, inspect it, then mount datasets.
   - **Btrfs:** while still locked, verify every physical member by stable `/dev/disk/by-id/...` path and, for an encrypted pool, check its LUKS2 label and UUID (`sudo blkid -t TYPE=crypto_LUKS`) against `/var/lib/nas-storage/layout.json` (intact LUKS2 members carry their own headers; restore `/var/lib/nas-storage/luks-headers/` only if a header is damaged). Inspect an unencrypted pool immediately with `sudo btrfs filesystem show`; for an encrypted pool, do not run `nas-secrets activate` until step 5 restores `/var/lib/nas-storage/choice.env` and the KeePassXC database, then run `sudo btrfs filesystem show /tank` after unlock.
5. Restore the repository, `/var/lib/nas-storage` (including `choice.env` and any LUKS2 header backups), KDBX, Authentik database/media, and critical-state backup.
6. Build and activate the configuration with `nas.installationReady = false` first. Run `./scripts/preflight.sh`, correct the target-specific values, then set it to true and build again.
7. Run the verification checklist at the end of this document before enabling scheduled jobs.

## Existing ZFS pool import

Inspect before importing:

```bash
sudo zpool import
sudo zpool import -N -o readonly=on tank
sudo zpool status -v tank
sudo zfs list -r tank
sudo zpool export tank
```

For the real writable import:

```bash
sudo zpool import -N tank
sudo zfs load-key -a        # only for encrypted datasets after the key is available
sudo zfs mount -a
sudo zfs list -o name,mountpoint,canmount,mounted -r tank
```

The expected appliance dataset is `NAS_STORAGE_VOLUME` of `/var/lib/nas-storage/choice.env`, mounted exactly at `nas.storageRoot`. Do not create a replacement dataset over an unmounted recovery target.

## Encrypted-pool or dataset recovery

Restore the KDBX first. On a trusted local console:

```bash
sudo nas-secrets show-storage-key
```

Compare the key fingerprint to the offline record and the dataset property used by this project. Then load the key without echoing it into shell history. After activation:

```bash
sudo nas-secrets activate
sudo zfs get encryptionroot,keystatus,org.nixos:keystore-sha256 -r tank
sudo systemctl status nas-storage-unlock.service nas-storage-mount-guard.service
```

Test restored keys against a clone or read-only recovery environment whenever possible.

## KeePassXC recovery

1. Preserve the current KDBX and optional key file as private rollback material. For token-only recovery, restore only the matching `authentik-api-token` and `authentik-outpost-token` entries through the trusted stdin handoff in the [Authentik service-token recovery procedure](../src/admin/authentik.md#service-token). Preserve unrelated current ZFS keys and service secrets. Replace the entire KDBX and optional key file at the configured `nas.secrets` paths only when every affected secret has been verified against its service or encrypted dataset and the selected recovery point; matching Authentik tokens alone do not establish that.
2. Check ownership and permissions; the database must not be writable by unrelated users. Do not restore retired bootstrap entries.
3. Activate the restored credentials:

   ```bash
   sudo nas-secrets status
   sudo nas-secrets activate
   sudo nas-secrets check-authentik-token
   ```

   Do not write the API token to the system disk. After setup only the outpost token belongs there, and the activation renews that copy.

Complete the linked procedure's role checks, runtime read probe, outpost restart and fresh browser sign-in. A missing bootstrap-token warning alone does not prove the token has the required permissions or the outpost can restart. Interrupted first-start recovery must retain its existing journal and authority checks; do not initialize replacement bootstrap credentials to bypass them.

## Authentik PostgreSQL and media restore

Stop the identity stack before replacing state:

```bash
sudo systemctl stop nas-protected-services.target
sudo systemctl start postgresql.service
```

Restore Authentik media to its backed-up path with original ownership. Restore the custom-format PostgreSQL dump into an empty database using the PostgreSQL version from the active NixOS generation. A typical sequence is:

```bash
sudo -u postgres dropdb --if-exists authentik
sudo -u postgres createdb --template template0 -O authentik authentik
sudo cat /root/restore/files/var/lib/nas-backup/staging/authentik-database/database.pgdump | sudo -u postgres pg_restore --dbname=authentik --exit-on-error
```

The dump is read by root and passed on, because the `postgres` user cannot open files under `/root`. Do not add `--no-owner`: every table would then belong to `postgres`, and Authentik could not use its database.

The exact database/user names must match the installed module configuration and backup metadata. Then run migrations before the worker/server:

```bash
sudo systemctl start authentik-migrate.service
sudo systemctl status authentik-migrate.service
sudo systemctl start authentik-worker.service authentik.service
curl --fail http://127.0.0.1:1021/identity/-/health/ready/
```

After login, confirm there is at least one enabled explicit `nas_admin` member and that `nas_admin` is the only reserved NAS group with Authentik superuser status. Run:

```bash
sudo nas-identity-sync verify-token
sudo nas-identity-sync status
sudo nas-identity-sync sync-syncthing
```

## Lost Authentik database with intact filesystem data

Restore the dump from the Restic backup when there is one, as described above. Rebuilding Authentik without it has no tested procedure: setup retired the bootstrap credentials, so `nas-identity-sync bootstrap` cannot run. An administrator then has to do it by hand in Authentik:

1. Open the new database with the recovery tools of Authentik itself.
2. Recreate the NAS proxy provider/application, embedded-outpost assignment, authorization/MFA flows, and application bindings.
3. Keep at least one enabled explicit account in `nas_admin`; recreate any additional trusted administrators and ordinary users with the same usernames and memberships.
4. Verify that the bundled `nas-user-settings` blueprint/flow is present.
5. Restore each user's `nasSyncthingDevices` attribute when that feature is used.
6. Install a scoped runtime token and verify it.
7. Run `nas-identity-sync status`.

CopyParty access does not need to be regenerated from Authentik. Its native volume/ACL configuration remains authoritative; restoring matching usernames/groups reconnects ACL references without rewriting share definitions.

## CopyParty recovery

Restore `/var/lib/copyparty/user.d/` and the staged native CopyParty databases (`shares.db`, and `sessions.db` when required) to CopyParty's XDG configuration directory. There is no generated Authentik include to recreate.

```bash
sudo systemctl restart copyparty.service
sudo systemctl status copyparty.service
```

Confirm:

- `/shares/admin/copyparty-config` is visible only to `nas_admin`, and `/shares` only to `nas_admin` and `application.copyparty.files`;
- dynamic personal volumes resolve to the intended ZFS paths;
- shared/group volumes reference the correct Authentik group names;
- native share links and flags behave as expected;
- TFTP policy is correct when enabled.

The volume flags are in the `--help-flags` text of the CopyParty documentation.

## Grafana and ntfy recovery

The restored files under `/var/lib/grafana` and `/var/lib/ntfy-sh` can hold a database that was being written during the backup. Replace it with the copy that SQLite made:

```bash
staging=/root/restore/files/var/lib/nas-backup/staging/monitoring-databases   # where you restored the backup
sudo systemctl stop grafana.service ntfy-sh.service
sudo rm -f /var/lib/grafana/data/grafana.db-{wal,shm} /var/lib/ntfy-sh/user.db-{wal,shm}
sudo cp --no-preserve=mode,ownership "$staging/grafana.db" /var/lib/grafana/data/grafana.db
sudo chown grafana:grafana /var/lib/grafana/data/grafana.db
sudo cp --no-preserve=mode "$staging/user.db" /var/lib/ntfy-sh/user.db
sudo chown --reference=/var/lib/ntfy-sh/. /var/lib/ntfy-sh/user.db
sudo systemctl start grafana.service ntfy-sh.service
```

## Vaultwarden recovery

The Restic backup holds a consistent copy of the data directory in `/var/lib/nas-backup/staging/vaultwarden-data`: the database `db.sqlite3`, the keys, the attachments and the settings. Unlock the NAS first. The data directory is `vaultwarden` under the storage root, `/tank` by default (`sudo systemctl show -p ReadWritePaths vaultwarden.service` names it).

```bash
sudo systemctl stop vaultwarden.service
sudo mv /tank/vaultwarden /tank/vaultwarden.before-restore
sudo cp -a /root/restore/files/var/lib/nas-backup/staging/vaultwarden-data /tank/vaultwarden
sudo chown -R vaultwarden:vaultwarden /tank/vaultwarden
sudo chmod 0700 /tank/vaultwarden
sudo systemctl start vaultwarden.service
```

Sign in and open an entry with an attachment. Then delete the old directory.

## Syncthing identity recovery

Restore the complete Syncthing configuration directory, including `config.xml`, `cert.pem`, and `key.pem`; those files preserve the local device identity and REST API key. Restore user device declarations in Authentik's `nasSyncthingDevices` attributes. Then:

```bash
sudo systemctl start syncthing.service
sudo nas-identity-sync sync-syncthing
sudo systemctl status syncthing.service
```

Check that only reserved `nas-` folders/devices were reconciled. The global `/syncthing/` UI is admin-only; ordinary users edit declarations through Authentik at `/settings/syncthing`.

## Restic boot/system recovery

`nas-state` contains only runtime-editable control configuration: Managed Services
desired state, CopyParty administrator configuration, enabled NetworkManager
profiles. It does not contain KeePass,
Authentik databases/media, Syncthing identity, application databases, or VM data.
Recover those separately from Restic/native dumps, ZFS snapshots/replication,
or the application's own backup. Exporting the control bundle does not stop
application workloads. Perform network-profile restores from an out-of-band
console because they can interrupt remote access.

Before a full restore, validate and compare a current state bundle when one is available. Each Restic backup holds one as `control-state.tar.gz` in the staging directory. It restores only on a NAS with the same host name and application settings registry, the same major and minor version, and the key from the KeePassXC database of that time, so restore the KeePassXC database first and activate it. When one of these differs, use the files in the backup instead:

```bash
sudo nas-state validate /path/to/nas-state.tar.gz
sudo nas-state diff /path/to/nas-state.tar.gz
```

`nas-state restore` requires an exact hostname confirmation, explicit sensitive-state permission, and creates a rollback bundle before applying authorities. Use `--allow-partial` only when the manifest identifies an understood missing optional authority.

The job NAS stores `/boot`, machine and SSH identity, the Nix configuration, KeePass, Authentik media/database dump, CopyParty mutable configuration plus staged native share-link databases, Syncthing identity, the secrets and settings of Hangar, and selected service state.

When the repository is on the same ZFS pool, import, unlock and mount the pool before using Restic. Restore the boot/configuration paths to a staging directory first, compare them, and then copy the required files to the new boot device. A same-pool repository does not help when that pool is lost, or when the pool is encrypted and its key was lost with the system disk; use the Syncoid replica or an external Restic repository in that scenario.

## Syncoid replica recovery

Import the destination pool read-only first when practical, inspect snapshots, and select the intended recovery point. Replicate or clone into a new dataset rather than overwriting the only surviving copy.

When the pool of the NAS is lost, restore the replica into a new pool. A raw replica of an encrypted dataset carries the encryption, but not the mount point and the properties by which `nas-secrets activate` recognizes the dataset, so these are set again. The commands use the default names `tank`, `tank/nas` and `/tank`; replace them with `NAS_STORAGE_POOL` and `NAS_STORAGE_VOLUME` of `/var/lib/nas-storage/choice.env`, and with `nas.storageRoot`. You need the raw ZFS key from the offline record, here as `/root/zfs-recovery-key`.

1. Create the pool on the new disks, with the layout you want:

   ```bash
   sudo zpool create -o ashift=12 -O compression=zstd -O atime=off -O xattr=sa \
     -O acltype=posixacl -O mountpoint=none tank \
     mirror /dev/disk/by-id/DISK1 /dev/disk/by-id/DISK2
   ```

2. Copy the newest snapshot back, without mounting it:

   ```bash
   ssh backup-nas zfs list -t snapshot -o name -s creation tank/replicas/nas | tail -1
   ssh backup-nas zfs send -w -R tank/replicas/nas@SNAPSHOT | sudo zfs receive -u tank/nas
   ```

3. For an encrypted dataset, load the key and record it. A child dataset that was replicated on its own has its own key location; the second command makes it follow its parent again:

   ```bash
   sudo zfs load-key -r -L file:///root/zfs-recovery-key tank/nas
   sudo zfs list -H -r -o name,encryptionroot tank/nas \
     | awk '$1 != "tank/nas" && $1 == $2 {print $1}' \
     | xargs -r -n 1 sudo zfs change-key -i
   sudo zfs set keylocation=file:///run/nas-secret-runtime/live/storage/key tank/nas
   sudo zfs set org.nixos:keystore-sha256="$(sudo cat /root/zfs-recovery-key | tr -d '\n' | sha256sum | cut -d ' ' -f 1)" tank/nas
   ```

4. Set the mount point and mount the datasets with their key from KeePassXC:

   ```bash
   sudo zfs set mountpoint=/tank tank/nas
   sudo nas-secrets activate
   sudo zfs list -r -o name,mountpoint,mounted,keystatus tank/nas
   ```

Delete `/root/zfs-recovery-key` afterwards, and perform the full verification checklist below. The automated tests do not cover these steps: practice them in the restore drill, with a spare disk as the new pool.

## Btrfs recovery

Use these procedures when `NAS_STORAGE_BACKEND=btrfs` in `/var/lib/nas-storage/choice.env`. Replace `tank`, `tank/nas`, and `/tank` with your configured pool name, volume name, and `nas.storageRoot`.

### LUKS2 header restore

On an encrypted Btrfs pool, each pool disk has its own LUKS2 header labeled with the pool name and subsystem `nas-btrfs`. Losing a member's LUKS2 header destroys access to that member even if the KeePassXC storage key survives. Compressed header backups live at `/var/lib/nas-storage/luks-headers/<pool>/<uuid>.hdr.gz` (mode `0600`) and are included in system backups alongside `/var/lib/nas-storage/layout.json`.

1. Stop protected services and lock storage so the filesystem is cleanly unmounted and its mappers are closed:

   ```bash
   sudo systemctl stop nas-protected-services.target
   sudo nas-storage lock
   ```

   `nas-storage lock` discovers LUKS2 members through `blkid`, so it can miss a disk whose LUKS2 header is already damaged. If `nas-storage lock` cannot run (for example, offline recovery from an installer USB) or leaves the affected mapper open, unmount `/tank` if still mounted and close the affected mapper explicitly without ignoring errors:

   ```bash
   sudo umount /tank
   sudo cryptsetup close -- "nas-<pool>-<uuid>"
   ```

   On **both** the `nas-storage lock` path and the manual/offline path, do not continue until both checks confirm the filesystem is unmounted and the target mapper is closed:

   ```bash
   findmnt /tank && echo "ERROR: still mounted" || echo "ok: unmounted"
   test ! -e "/dev/mapper/nas-<pool>-<uuid>" && echo "ok: mapper closed" || echo "ERROR: mapper still open"
   ```

2. Match the target disk's `/dev/disk/by-id/...` path and serial number against its recorded `luksUuid` in `/var/lib/nas-storage/layout.json`. Never restore a header onto the wrong disk: the wrong header overwrites the first megabytes of that device.

3. From a root shell (`sudo -i`), decompress the matching header backup into a private file on tmpfs, restore it, and remove the temporary file:

   ```bash
   umask 077
   tmp_hdr=$(mktemp /run/luks-header-restore.XXXXXX)
   gzip -dc "/var/lib/nas-storage/luks-headers/<pool>/<uuid>.hdr.gz" > "$tmp_hdr"
   cryptsetup luksHeaderRestore /dev/disk/by-id/AFFECTED_DISK --header-backup-file "$tmp_hdr"
   rm -f -- "$tmp_hdr"
   exit
   ```

4. Verify the restored header and unlock normally:

   ```bash
   sudo cryptsetup luksDump /dev/disk/by-id/AFFECTED_DISK
   sudo nas-secrets activate
   sudo nas-doctor
   ```

### Degraded two-disk `raid1` (`degraded,ro`)

When a Btrfs pool unlocks with a missing device, `nas-storage unlock` mounts it `degraded,ro` first, reads `btrfs filesystem df`, and remounts read-write only when enough devices remain to satisfy the pool's redundant data and metadata profiles (for example, a 3-disk `raid1` pool with 1 disk missing). A two-disk `raid1` pool missing one disk deliberately stays mounted **`degraded,ro`** so Btrfs cannot fall back to unredundant `single` chunks.

1. Inspect the surviving devices and profiles:

   ```bash
   sudo btrfs filesystem show
   sudo btrfs filesystem df /tank
   sudo btrfs device stats /tank
   ```

2. While `degraded,ro`, you can still read and copy out files or verify backups.
3. Replace the missing disk using Cockpit **Disks** (recommended) or the manual procedure below to return the pool to normal read-write operation. Do not manually remount `rw` without replacing the missing disk unless you accept unredundant `single` allocations and plan to rebalance immediately afterward.

### Encrypted disk replacement

Use Cockpit **Disks** ([Replace, add, and test disks](../src/admin/disks.md)) whenever available. From a console or SSH session, use the same guarded API command so that serial-number confirmation, device-in-use checks, the appliance lock, LUKS2 header backup, resizing, rebalancing, and automatic `remount,ro` rollback on failure all stay active:

1. Inspect the pool and unused disks to get the exact member `id` and replacement `/dev/disk/by-id/...` path:

   ```bash
   sudo nas-cockpit-api disks
   ```

2. Review the exact replacement plan and confirm the target disk's serial number (send the JSON request on stdin):

   ```bash
   sudo nas-cockpit-api disks-review <<'EOF'
   {"request":{"action":"replace","pool":"tank","member":"OLD_MEMBER_ID","disks":["/dev/disk/by-id/NEW_DISK"]}}
   EOF
   ```

3. Apply the reviewed replacement using the exact `reviewed` array returned by `disks-review` and the typed serial number in `confirmed`:

   ```bash
   sudo nas-cockpit-api disks-change <<'EOF'
   {"request":{"action":"replace","pool":"tank","member":"OLD_MEMBER_ID","disks":["/dev/disk/by-id/NEW_DISK"],"reviewed":[...],"confirmed":["EXACT_SERIAL"]}}
   EOF
   ```

4. After replacement completes, run a scrub and verify health:

   ```bash
   sudo systemctl start nas-storage-manual-scrub.service
   sudo nas-doctor
   ```

For an unencrypted Btrfs pool, the same `disks-review` / `disks-change` workflow applies without LUKS2 formatting or header backup. Avoid manual `wipefs --all --force` + `btrfs replace` unless the appliance tooling itself cannot run; if you ever must run it offline, verify the disk is unused and unmounted first, keep the serial number verified, and remount the pool `degraded,ro` again if `btrfs replace` fails.

### `btrfs receive` replica recovery

Btrfs replication streams read-only `sync-*` snapshots via `btrfs send | btrfs receive` to another Btrfs filesystem (local or over SSH). When the NAS pool is lost, recreate the pool on replacement disks and receive the newest `sync-*` snapshot back.

1. Prepare the replacement disks (confirm every target `/dev/disk/by-id/...` path is empty with `lsblk` first). For an unencrypted pool, use the raw `/dev/disk/by-id/...` paths directly in step 2. For an encrypted pool, LUKS2-format and open each replacement disk with the offline 64-byte raw storage recovery key (`/root/storage-recovery-key`; replace `aes-xts-plain64` if your pool used a different cipher):

   ```bash
   POOL=tank
   for DEV in /dev/disk/by-id/DISK1 /dev/disk/by-id/DISK2; do
     sudo cryptsetup luksFormat --batch-mode --type luks2 \
       --cipher aes-xts-plain64 --key-size 512 \
       --hash sha256 --pbkdf argon2id \
       --label "$POOL" --subsystem nas-btrfs \
       --key-file /root/storage-recovery-key --keyfile-size 64 -- "$DEV"
     UUID=$(sudo cryptsetup luksUUID -- "$DEV")
     sudo cryptsetup open --type luks2 \
       --key-file /root/storage-recovery-key --keyfile-size 64 \
       -- "$DEV" "nas-${POOL}-${UUID}"
   done
   ```

2. Create the Btrfs filesystem with the intended profile (for example `raid1` across two devices) and mount its top-level subvolume temporarily (use the `/dev/mapper/nas-tank-<UUID>` paths created above, or raw `/dev/disk/by-id/...` paths for an unencrypted pool):

   ```bash
   sudo mkfs.btrfs -L tank -d raid1 -m raid1 /dev/mapper/nas-tank-UUID1 /dev/mapper/nas-tank-UUID2
   sudo mkdir -p /mnt/btrfs-top
   sudo mount -t btrfs -o rw,noatime,compress=zstd,space_cache=v2,subvolid=5 /dev/mapper/nas-tank-UUID1 /mnt/btrfs-top
   ```

3. Stream the newest top-level `sync-*` snapshot from the replica host (or local replica path) into the top-level subvolume, create a writable `nas` subvolume from it, and restore every replicated child subvolume. Snapshot names end with the UTC timestamp (`sync-<time>` or `sync-<hash>-<time>`), so always sort on the final `-`-separated timestamp field rather than plain lexical order.

   > **Child subvolume note:** Application child subvolumes under `nas/` are replicated into `<TARGET>/children/<path>/sync-*` together with PR #525 (before #525, `nas-storage replicate` copies only the top-level volume and does not replicate child subvolumes). With child replication active, restoring only the top-level snapshot leaves empty directories where child subvolumes lived; restore every child subvolume parents-first and verify all of them before treating recovery as complete.

   ```bash
   REPLICA_HOST="root@backup-nas"
   REPLICA_DIR="/srv/replicas/nas"

   # 1) Receive the newest top-level snapshot (sorted by trailing timestamp field)
   SNAP=$(ssh "$REPLICA_HOST" "ls -1 '$REPLICA_DIR'" \
     | grep '^sync-' \
     | awk -F- '{print $NF, $0}' | sort | tail -1 | cut -d' ' -f2-)
   ssh "$REPLICA_HOST" "btrfs send '$REPLICA_DIR/$SNAP'" | sudo btrfs receive /mnt/btrfs-top
   sudo btrfs subvolume snapshot "/mnt/btrfs-top/$SNAP" /mnt/btrfs-top/nas

   # 2) Receive the newest snapshot of each child subvolume under children/, parents first
   if ssh -n "$REPLICA_HOST" "test -d '$REPLICA_DIR/children'"; then
     sudo mkdir -p /mnt/btrfs-top/.recv-children
     ssh -n "$REPLICA_HOST" "find '$REPLICA_DIR/children' -mindepth 1 -maxdepth 8 -type d -name 'sync-*' -prune -printf '%h\n'" \
       | sed "s|^$REPLICA_DIR/children/||" \
       | LC_ALL=C sort -u \
       | while IFS= read -r rel; do
           CHILD_SNAP=$(ssh -n "$REPLICA_HOST" "ls -1 '$REPLICA_DIR/children/$rel'" \
             | grep '^sync-' \
             | awk -F- '{print $NF, $0}' | sort | tail -1 | cut -d' ' -f2-)
           recv_dir="/mnt/btrfs-top/.recv-children/$rel"
           dst="/mnt/btrfs-top/nas/$rel"
           sudo mkdir -p -- "$recv_dir" "$(dirname -- "$dst")"
           ssh -n "$REPLICA_HOST" "btrfs send '$REPLICA_DIR/children/$rel/$CHILD_SNAP'" \
             | sudo btrfs receive -- "$recv_dir"
           # Parent snapshots contain an empty directory stub at nested subvolume mountpoints.
           if [ -d "$dst" ]; then
             sudo rmdir -- "$dst"
           fi
           sudo btrfs subvolume snapshot "$recv_dir/$CHILD_SNAP" "$dst"
         done
   fi

   # Verify top-level nas and every expected child subvolume before unmounting:
   sudo btrfs subvolume list /mnt/btrfs-top
   sudo umount /mnt/btrfs-top
   ```

   Do not treat recovery as complete until `btrfs subvolume list /mnt/btrfs-top` confirms every expected child subvolume under `nas/` is present and populated. After recovery, run a fresh full replication (`sudo systemctl start nas-storage-replication.service`, which uses the configured target and records the run) unless you have placed and verified the matching incremental parent snapshots under `/tank/.snapshots/` (snapshots left at the top level or under `.recv-children/` are invisible to `nas-storage replicate`).

4. Save fresh LUKS2 header backups (if encrypted), delete `/root/storage-recovery-key`, unlock the appliance, and verify:

   ```bash
   sudo nas-storage backup-luks-headers
   sudo rm -f -- /root/storage-recovery-key
   sudo nas-secrets activate
   sudo btrfs filesystem show /tank
   sudo nas-doctor
   ```

## Failed Nix generation or deployment

When a check fails, `nas-update --apply` returns to the previous generation and restores the settings of applications, CopyParty and the network. If the new version changed the tables of Authentik, it also restores the Authentik database of before the update; what was changed there during the update is lost. It does not restore other databases: if the new version changed the one of Vaultwarden, Grafana or an application, restore it from the last backup.

If the rollback fails, or if a power cut stops the update, `sudo nas-update --status`, `nas-doctor` and Cockpit say so. They compare `/var/lib/nas-update/journal.json` with the running system and the system of the next boot:

| Stopped during | After a reboot the NAS runs | What to do |
|---|---|---|
| `validate`, `capture` | the previous system, unchanged | Start the update again. |
| `apply`, `verify` | the previous system, but settings that the new system changed remain | Check the NAS. Restore the captured settings if necessary, or start the update again. |
| `persist`, `confirm` | the previous or the new system, whichever the profile names | If it is the new one, run the same command again: it repeats the checks and closes the update. Or return to the previous system. |
| `rollback`, or the rollback failed | possibly a mixture | `--apply` refuses. Repair the NAS as described below. |

Without a reboot the new system can still run although it is not persistent. `--apply` then refuses as well; reboot to return to the previous system.

The journal names the previous system (`previousSystem`), the new one (`candidateSystem`), the captured settings (`stateSnapshot`) and the copy of the Authentik database (`databaseDump`, restored like a [backup](#authentik-postgresql-and-media-restore)). `/var/lib/nas-update/rollback.log` has the output of a rollback that a terminal started. To restore the settings, first look at the differences:

```bash
sudo nas-state diff /var/lib/nas-update/pre-activation-<...>.tar.gz
sudo nas-state restore /var/lib/nas-update/pre-activation-<...>.tar.gz --apply --include-sensitive --allow-partial --confirm-host <hostname>
```

When the NAS works, close the update. The command repairs nothing:

```bash
sudo nas-update --acknowledge-recovery
```

For manual rollback:

```bash
sudo nixos-rebuild switch --rollback
sudo systemctl --failed
sudo nas-doctor
```

An older generation can also be selected in the bootloader. Do not garbage-collect known-good generations until a recovery drill has succeeded.

## Full restore verification checklist

Before reenabling timers, backups, or external clients, verify storage health (ZFS or Btrfs) and appliance services:

```bash
# ZFS pools:
sudo zpool status -v
sudo zfs list -o name,mountpoint,mounted -r tank
# Btrfs pools:
sudo btrfs filesystem show /tank
sudo btrfs device stats /tank

sudo systemctl --failed
sudo nas-secrets status
sudo nas-secrets check-authentik-token
sudo nas-identity-sync verify-token
sudo nas-identity-sync status
sudo nas-managed-services-control status
sudo nas-managed-services-control reconcile
sudo nas-update --status --json
sudo nas-doctor
```

Then confirm:

- Authentik login and MFA work;
- at least one enabled explicit `nas_admin` member exists;
- ordinary users manage passwords/MFA/profile and their own Syncthing declarations through Authentik;
- `/syncthing/`, CopyParty configuration, Cockpit administration, and app flags are admin-only;
- personal and shared CopyParty permissions match Authentik groups;
- a test snapshot and restore-safety snapshot can be created;
- a small test file can be restored from backup;
- alert delivery works; and
- Cockpit **NAS Help** loads and search finds the command help;
- restoring the job NAS on a machine that has only your offline records, and replica recovery (Syncoid or `btrfs receive`), have both been tested.

Perform a quarterly restore drill against disposable media or a VM and record the date, backup snapshot, commands used, failures, and corrective actions.

### Locked-boot recovery

If secrets are locked, recover through the local console, SSH with a provisioned recovery key, or hardware KVM. Run `sudo nas-secrets activate`, repair any reported failure, and then verify the normal Caddy and Authentik browser route. Do not add a firewall exception or a direct Cockpit browser route.
