# Use an existing ZFS pool

Setup can take over a pool that TrueNAS or another system made. Your data stays
where it is. The NAS adds one dataset for itself (`nas.zfsDataset`) and shows
the datasets you list in the share tree. It never runs `zpool upgrade`, so the
old system can still read the pool afterwards.

A pool is not a backup. Have a copy on other disks before you move it.

## 1. Release the pool on the old system

1. Write down the pool name, the datasets, and how each encrypted dataset is
   unlocked. On TrueNAS, download the keys of encrypted datasets.
2. Stop everything that writes to the pool.
3. Export the pool. On TrueNAS this is **Export/Disconnect** on the storage page.
   Leave **Destroy data on this pool** off.
4. Shut the system down and move the disks. Do not move its system disk.

If the old system is gone, the pool was not exported. Setup shows this and
imports the pool only after you confirm that no other system uses the disks.

## 2. Tell the NAS the name of the pool

The NAS uses the pool `tank` and the dataset `tank/nas`. For another pool, set
both in `/etc/nixos/machine/local.nix` before setup and run `sudo nas-rebuild switch`:

```nix
nas.zfsPool = "main";
nas.zfsDataset = "main/nas";
```

Choose a name for the dataset that the pool does not have yet. A pool with a
space in its name needs a new one first; `sudo zpool import -N "Old Pool" main`
imports it as `main`.

## 3. Import it in the setup wizard

The storage step finds the pool. **Show what the pool holds** imports it
read-only, lists its datasets and exports it again. It names any feature that
this ZFS version can only read; such a pool cannot be used. **Import the pool**
then imports it for use, and setup creates its own dataset in it. No dataset of
the old system is mounted, and none is changed.

On the console, `sudo nas-setup inspect-pool` and `sudo nas-setup import-pool` do the same.

## 4. Show your datasets in the share tree

List each dataset in `/etc/nixos/machine/local.nix` with the name of its folder, then run `sudo nas-rebuild switch`:

```nix
nas.existingDatasets = {
  media.dataset = "tank/media";
  photos.dataset = "tank/family/photos";
  "old backups" = {
    dataset = "tank/backups";
    snapshots = false;
  };
};
```

`tank/media` and the datasets below it now appear at `/tank/shares/media`, and in
CopyParty at `/shares/media`. A dataset that is not listed stays unmounted.
Until a listed dataset is mounted, its folder is empty and read-only.

- **Snapshots** follow the schedule of `nas.zfsDataset` unless `snapshots` is
  false. Snapshots of the old system stay until you delete them.
- **Backups:** add the folders to a job in [Hangar](backups.md). Syncoid
  replicates only `nas.zfsDataset`.
- **Cloud sync:** set `dataset` of the [task](cloud-sync.md) to the dataset that
  holds the folder.

### Rights

The files keep the owners of the old system, and those user IDs mean nothing
here. CopyParty reads and writes as the user `copyparty`. TrueNAS datasets often
have NFSv4 access lists, which Linux ignores. If CopyParty can neither read nor
write a dataset, give it the files:

```console
sudo chown -R copyparty:copyparty /tank/shares/media
sudo chmod -R u+rwX /tank/shares/media
```

This changes the owner of every file. Take a snapshot first if you may go back:
`sudo zfs snapshot -r tank/media@before-nas`.

Everybody in `application.copyparty.files` can read a folder of the share tree
that CopyParty can read, and only administrators can write to it. Before you
list a private dataset, give its folder a [volume](copyparty.md) with its own
rights.

### Encrypted datasets

The NAS stores only the key of its own dataset in KeePassXC. A dataset that the
old system encrypted stays locked until you load its key, after each unlock of
the NAS:

```console
sudo zfs load-key tank/private
sudo systemctl restart nas-existing-datasets.service
```

For a TrueNAS key file, add `-L prompt` and paste the 64 digits. You can keep the
passphrase or the key in KeePassXC yourself. `nas-zfs-lock` unmounts these datasets and
forgets their keys too.

## What does not come along

| On TrueNAS | Here |
|---|---|
| SMB and NFS shares | None. Use CopyParty in the browser or over WebDAV, or Syncthing |
| Users, groups and passwords | Create [accounts](accounts.md) again |
| Access lists | Ignored; see [Rights](#rights) |
| Apps and their data in `ix-apps` | Add each [application](applications.md) again and copy its data |
| Virtual machines on zvols | The zvol stays; define the machine again in Cockpit |
| Snapshot, replication and cloud tasks | Snapshots are automatic; set up the others again |
| Alerts and SMART tests | On by default; set where [alerts](observability.md) go |

## Going back

Set `nas.existingDatasets` back, then run `nas-zfs-lock` and
`sudo zpool export tank`. The old system can import the pool. The dataset of the
NAS stays in it until you destroy it. A dataset that you changed with `chown`
needs its old owners again.
