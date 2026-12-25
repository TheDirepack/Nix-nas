# Cloud sync

A cloud sync task copies one folder of the shares to a cloud, or from one, on a schedule. [rclone](https://rclone.org/) does the copy, so every provider that it supports works. There is no task until you declare one.

**Cloud sync is not a backup.** It carries every change to the other side, also a wrong one: a file that ransomware encrypted replaces the good copy in the cloud at the next run. Use it to share a folder, to collect files, or to have a second current copy. Keep [snapshots, replication and backups](backups.md) as well, and turn on versions in the bucket if the provider has them.

## What a task does

| Direction | New and changed files | Files that the source no longer has |
|---|---|---|
| `push` | copied from the NAS to the remote | stay on the remote |
| `pull` | copied from the remote to the NAS; a newer file on the NAS stays | stay on the NAS |
| `mirror` | copied from the NAS to the remote | **deleted from the remote**, within the limits below |

No task ever deletes a file on the NAS. All three replace changed files, and no limit applies to that.

## Set up a remote

1. Create the remote on any computer that has rclone, in a file of its own:

   ```bash
   rclone config --config ./rclone.conf
   ```

   Give it a key that can only reach the one bucket or folder. A remote that signs in through a browser works too, but the NAS does not store a sign-in token that the provider renews. If the provider makes the old token invalid, the task fails until you store the configuration again.

2. Store the whole file in KeePassXC. Copy the output of the first command, then paste it into the second one on the NAS:

   ```bash
   base64 -w0 rclone.conf
   sudo nas-secrets set-cloud-sync-config
   ```

   The text may have at most 4096 characters, which is a file of 3 kB. In KeePassXC it is the password of the entry `cloud-sync-rclone-config`. Delete `rclone.conf` afterwards.

3. Declare the tasks as shown below and apply the configuration.
4. Run `sudo nas-secrets activate`. Do this after every change of the stored file.
5. Start the task once and look at the result:

   ```bash
   sudo systemctl start nas-cloud-sync-photos
   journalctl -u nas-cloud-sync-photos
   ```

There is one stored file for all tasks, and it may have many remotes. Every task can read all of it while it runs.

### Example: a bucket

The stored `rclone.conf`, here for an S3 service:

```ini
[bucket]
type = s3
provider = Other
endpoint = https://s3.example.com
access_key_id = EXAMPLE
secret_access_key = EXAMPLE
```

```nix
nas.cloudSync.tasks.scans = {
  direction = "push";
  folder = "office/scans";       # below <zfsRoot>/shares
  remote = "bucket:my-nas/scans";
  onCalendar = "hourly";
};
```

### Example: an encrypted mirror

A `crypt` remote encrypts names and contents before they leave the NAS. Add it to the same file, on top of the bucket. `rclone config` asks for the password and stores it in its own form:

```ini
[secret]
type = crypt
remote = bucket:my-nas/encrypted
password = WRITTEN-BY-RCLONE-CONFIG
```

```nix
nas.cloudSync.tasks.photos = {
  direction = "mirror";
  folder = "family/photos";
  remote = "secret:photos";
  onCalendar = "daily";
};
```

Without the password nobody can read the files, also not you. It is in the KeePassXC database; keep a copy of that file away from the NAS.

## When a task refuses to run

Each run checks first and refuses when it cannot be sure:

| Reason | What to do |
|---|---|
| The folder is missing, or a link leads to it | Correct `folder` |
| The folder is not on the dataset `nas.zfsDataset` | A folder on a child dataset needs that name in the option `dataset`. Otherwise the dataset is not mounted. |
| A mirror whose folder is empty | Restore the files. If they are really gone, delete the copy at the provider. |
| A mirror for which the files of one side cannot be counted | Read the journal: usually the network or the key |
| A mirror that would delete too much | See below |
| No usable configuration in the vault | Steps 2 and 4 above |

A mirror may delete at most `maxDelete` files (100) **and** at most `maxDeletePercent` of the files on the remote (25). Both limits hold. In a very small folder the second one can permit nothing: with three files, one deletion is already a third.

After you deleted many files on purpose, raise the limits of the task, apply, start it once, and take the change back.

rclone gets the same limit and counts again, because files can disappear between the check and the copy. When it reaches the limit it stops and the task fails. The remote then has all new and changed files, lost at most the permitted number, and still has the other old files. The next run checks again from the start.

## Good to know

- Tasks run only while the NAS is unlocked. Locking stops a running task, and that is no failure; the next run continues. A run that was missed starts after the unlock.
- A task does not follow links and skips them. CopyParty stores a second copy of a file as a real file, not as a link, so it is included.
- Unfinished uploads of CopyParty (`*.PARTIAL`) are left out on both sides.
- Files that a pull brings belong to CopyParty, like uploads in the browser. A pull can write only into its own folder.
- A `zfs rollback` in Cockpit is refused while a task runs.
- `remote` is visible to every user of the NAS. Keep keys and options in the stored file. The task accepts only `NAME:PATH`.

## Results and alerts

`nas-doctor` and the health overview of Cockpit show the tasks under **Services**, with the last result, its age and the reason of a refusal. A task whose last success is older than `maxAgeDays` (8) is reported too; raise the value for a task that runs less than weekly.

A failed or refused task sends an alert like a failed backup. While the problem remains, the daily check sends one each day. With monitoring enabled, `NasBackupScheduleStopped` reports a timer that does not run.
