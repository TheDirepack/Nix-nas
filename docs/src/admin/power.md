# Save power

All of this is off by default. Set it in `/etc/nixos/machine` and apply it with `sudo nas-rebuild switch`.

## Let idle disks sleep

```nix
nas.power.spinDown = {
  enable = true;
  afterMinutes = 45;
};
```

The NAS stops a SATA hard disk that nobody used for this time. The next access starts it again and waits about ten seconds. SSDs, SAS disks and disks without SMART data are left alone, and so is a disk that runs a self-test.

Monitoring does not wake a disk. `smartd` checks a sleeping disk at the latest after a week, and its self-tests wait until the disk runs.

**A ZFS pool gains little from this.** Every file is spread over all disks of the pool, so they all start together. These things keep a pool awake:

- applications with a database on the pool, such as Immich, Home Assistant or Vaultwarden;
- the hourly snapshots, if anything changed;
- backups, replication, synchronization and scrubs.

The option helps most with a pool that only holds files, and with a disk for backups beside the pool. Each start wears a disk a little. If one wakes up many times a day, use a longer time or turn the option off.

The page **Disks** in Cockpit shows which disks sleep and how often each one woke up. The log has the times, which you can compare with those of other units:

```bash
sudo journalctl -u nas-disk-sleep
```

## Turn the NAS off at night

```nix
nas.power.night = {
  enable = true;
  off = "01:00";
  on = "07:00";
};
```

**The NAS is locked in the morning.** Its data and applications come back only after someone enters the KeePassXC password on the unlock page.

The NAS does not turn off while a backup, an update, a replication, a cloud synchronization, a disk test or a scrub runs. It tries again every five minutes, and stays on for that night if less than half an hour is left. It does not notice a person who uses it at that time.

The clock of the mainboard turns the NAS on. If it cannot do that, the NAS stays on and sends an alert. Some firmware ignores the clock until you allow "Wake on RTC", so watch the first morning.

Work that is planned for the night, such as the updates of applications at 04:00, runs after the unlock in the morning. To skip one night, run `sudo systemctl stop nas-power-off.timer` and start it again the next day.

## Other settings

| Option | Effect |
|---|---|
| `nas.power.saving = true;` | Idle PCI Express and SATA links save power. This also lets the processor rest deeper. If a disk or a network card then loses its connection, turn it off again. |
| `nas.power.wakeOnLan = true;` | A magic packet turns the NAS on. The firmware must allow it. |
| `nas.power.cpuGovernor` | The frequency policy of the processor. The default is right for almost everyone. |

A UPS is described in [Virtualization, UPS, Vaultwarden, and TFTP](virtualization-power.md).
