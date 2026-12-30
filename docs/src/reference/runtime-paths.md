# Runtime paths, ownership, and backup coverage

| Path | Purpose | Persistence/backup |
|---|---|---|
| `/run/nas-secrets` | Decrypted runtime service material | tmpfs/runtime only; rebuilt from KeePassXC |
| `/var/lib/nas-control-plane/nas-secrets/NAS.kdbx` | Default boot-side KeePassXC source database | Back up independently; it must remain available before storage unlock |
| `/var/lib/nas-control-plane/authentik-credentials/outpost-token` | Least-privilege embedded-outpost token used to gate `/unlock/` while locked | Root-only; refreshed from KeePass by each activation |
| `/run/nas-authentik/environment` | Per-boot Authentik secret key for the locked sign-in layer | tmpfs; the KeePass environment overrides it after unlock |
| `/run/nas-authentik-outpost/environment` | Outpost token for the forward-auth proxy, read by systemd and passed to the outpost's environment | tmpfs, root-only; rewritten on each outpost start |
| `/run/caddy/admin.sock` | Caddy admin API, used only by `caddy reload` | tmpfs, caddy-only directory; there is no TCP admin listener |
| `/run/nas-power/disks.json` | Which hard disks sleep, and how often each woke up | Exists only with `nas.power.spinDown` |
| `/run/nas-unlock/unlock.sock` | `nas-unlock-api` socket reachable only by Caddy and root | Proxied only by the locked Caddy configuration |
| `/var/lib/authentik` | Authentik files | Backup; PostgreSQL also requires database backup/restore |
| PostgreSQL `authentik` DB | Identities, groups, flows, applications | Consistent database backup required |
| `/var/lib/copyparty/user.d` | Authoritative mutable CopyParty configuration | Backup |
| CopyParty databases | Shares, sessions, indexes where configured | SQLite-consistent dump in the backup |
| `<storageRoot>/shares` | User and shared file data | Storage snapshots and replication (ZFS/Syncoid or Btrfs send/receive); in a Restic backup only with a job of your own |
| `/var/lib/syncthing` | Syncthing identity and configuration | Backup |
| `/var/lib/nas-control` | Desired state of the applications (`services/`) and its history | Backup |
| `/var/lib/nas-backup/staging` | Dumps, state bundle and `recovery-set.json` of the running backup | Exists only during the run; in each backup of the NAS |
| `/etc/hangar`, except `repos` and `buddy` | Jobs, schedules and settings of Hangar; its page writes them | Backup |
| `/etc/hangar/repos`, `/etc/hangar/buddy`, `/root/.config/rclone` | Repositories, passwords, buddies and cloud sign-ins; shown while the NAS is unlocked, on no disk | In `NAS-backup.kdbx` |
| `/var/lib/nas-control-plane/backup-secrets/NAS-backup.kdbx` | KeePass database with these secrets | Backup, and your notes outside the NAS |
| `/var/lib/hangar/state` | Results of the last backups | Not needed |
| `/var/lib/hangar/buddy` | What the NAS knows about the copies of its buddies: size, last copy, warnings | Not needed |
| `/run/nas-backup/tree` | Read-only view of all data of the running backup | Exists only during the run |
| `<storageRoot>/remote-access` | Identity of the NAS in Tailscale and NetBird | Backed up when Tailscale or NetBird is enabled (a used setup key cannot re-enroll the NAS) |
| `/var/lib/nas-lan-management/closed` | Exists while SSH and the administration pages stay closed on the LAN | Not needed; without it the LAN is open |
| `/run/nas-application-api/<id>/applications.sock` | Socket on which one application asks for [changes of others](../admin/applications.md#let-an-application-create-other-applications) | Runtime only |
| `/var/lib/nas-control/agents/agents.json` | [Agents](../admin/agents.md) and their limits; the page of the NAS in Cockpit writes it | In the state bundle, so in each backup |
| `/run/nas-mcp.sock`, `/run/nas-mcp/waiting` | Socket of the server for agents, for Caddy; the calls that wait for a person | Runtime only |
| `/run/nas-old-versions/http.sock` | Socket of the page with previous versions, for Caddy | Runtime only |
| `/var/lib/nas-cloud-sync` | Result of the last run of each cloud sync task | Disposable |
| `/var/lib/nas-audit` | [Who changed what](../admin/changes.md), one file per month | In the state bundle, so in each backup |
| `/var/lib/nas-updates` | The last answer of the image registries, and for each updated application the places of its data before and after | Not needed |
| `/var/lib/nas-backup/data-restore.json` | The two places of the last `restore-data`, so that an interrupted one can be explained | Not needed |
| `/var/lib/victoriametrics` | Metrics history | Disposable or protect via dataset/backup policy |
| `/var/lib/grafana/data/grafana.db` | Mutable Grafana dashboard/UI state | Backup when enabled (consistent SQLite copy in staging) |
| `/var/lib/nas-alert` | Alerts that wait for the unlock or for ntfy, and those of the last day that Alertmanager gets again after a restart | Disposable |
| `/var/lib/ntfy-sh` | Notification state | Backup when enabled |
| `<storageRoot>/virtual-machines` | VM images | Storage snapshots and replication |
| `/var/lib/nas-storage` | Selected pool/backend (`choice.env`), disk layout (`layout.json`), and compressed LUKS2 header backups (`luks-headers/`) | Backup |
| `/boot`, `/etc/nixos`, `/etc/ssh`, machine identity | Boot and reconstruction state | Backup |

A backup repository on the same data pool protects against accidental changes, not against loss of the pool. When the pool is encrypted, it also needs the key from the KeePassXC database (and LUKS2 headers for encrypted Btrfs), so it helps after a system-disk failure only if an off-host copy of that recovery material exists. Replication or another independent off-pool copy is required for whole-pool loss.
