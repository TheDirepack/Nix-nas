# Replace, add, and test disks

The page **Disks** of the NAS in Cockpit shows each pool with its disks, how many more disks may fail, and the disks that no pool uses. It names a disk by its serial number, which is also on its label.

Every change starts with a review. It lists the result and the disks that lose their contents. You confirm each of these disks with its serial number. The NAS then reads the disk again and changes nothing if the disk is a different one, is in use, or does not fit.

A disk without a serial number, one that is mounted or part of a pool, and a host-managed SMR disk cannot be chosen. A second change waits until the pool has finished moving data.

## Replace a disk

1. Look at the pool. A disk that is **Missing**, **Failed** or **About to fail** needs a replacement. A disk with errors may only have a loose cable.
2. Connect the new disk. It must be at least as large as the space that the pool uses on the old one.
3. Test the new disk, if there is time for that. With a missing disk and no redundancy left, replace first.
4. Select **Replace** beside the old disk, choose the new one and confirm.
5. Wait until the page shows no more copying. The pool works meanwhile. If the old disk still works, leave it connected until then, because the pool reads from it too.

A pool of single disks can move to a new disk only while the old one still works. If that disk is lost, restore the pool from its replica as described in the [Recovery runbook](../reference/project-RECOVERY.md).

## Get more space

| Way | Result |
|---|---|
| **Add a disk for more space** in a RAIDZ group | The space of one more disk. The number of disks that may fail stays the same. Existing files keep their old share of parity until they are written again. |
| Replace every disk of a group with a larger one, then **Use the whole size of the disks** | The space of the larger disks |
| **Add a group of disks** | The space of the new group. The pool then needs both groups. |

None of these can be undone. A new group must survive at least as many failed disks as the pool does now, so a mirror cannot get a single disk beside it.

**Add a mirrored disk** gives no space. It makes a mirror of a single disk, or adds one more copy.

The NAS cannot change a dRAID pool, or a pool of another backend. Use `zpool` for the first.

## Test a new disk

**Erase and test** writes to every place of a disk and reads it back. New disks fail most often in their first days, so do this before a disk holds data. First the disk runs its own long self-test, if it has one.

The test takes about a day for each 8 TB. It ends when the NAS restarts, and you can stop it; the page then shows that it did not finish. A disk that fails its test also causes an alert. Return it instead of using it.

The result is in `/var/lib/nas-disk-test/` on the system disk. The log is in the unit:

```bash
sudo journalctl -u 'nas-disk-test@*'
```
