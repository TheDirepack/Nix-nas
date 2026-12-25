# Runtime paths, ownership, and backup coverage

| Path | Purpose | Persistence/backup |
|---|---|---|
| `/run/nas-secrets` | Decrypted runtime service material | tmpfs/runtime only; rebuilt from KeePassXC |
| `/var/lib/nas-control-plane/nas-secrets/NAS.kdbx` | Default boot-side KeePassXC source database | Back up independently; it must remain available before ZFS unlock |
| `/var/lib/nas-control-plane/authentik-credentials/outpost-token` | Least-privilege embedded-outpost token used to gate `/unlock/` while locked | Root-only; refreshed from KeePass by each activation |
| `/run/nas-authentik/environment` | Per-boot Authentik secret key for the locked sign-in layer | tmpfs; the KeePass environment overrides it after unlock |
| `/run/nas-authentik-outpost/environment` | Outpost token for the forward-auth proxy, read by systemd and passed to the outpost's environment | tmpfs, root-only; rewritten on each outpost start |
| `/run/caddy/admin.sock` | Caddy admin API, used only by `caddy reload` | tmpfs, caddy-only directory; there is no TCP admin listener |
| `/run/nas-unlock/unlock.sock` | `nas-unlock-api` socket reachable only by Caddy and root | Proxied only by the locked Caddy configuration |
| `/var/lib/authentik` | Authentik files | Restic; PostgreSQL also requires database backup/restore |
| PostgreSQL `authentik` DB | Identities, groups, flows, applications | Consistent database backup required |
| `/var/lib/copyparty/user.d` | Authoritative mutable CopyParty configuration | Restic |
| CopyParty databases | Shares, sessions, indexes where configured | SQLite-consistent Restic staging |
| `<zfsRoot>/shares` | User and shared file data | ZFS snapshots and Syncoid; not duplicated by Restic |
| `/var/lib/syncthing` | Syncthing identity and configuration | Restic |
| `/var/lib/nas-control` | Desired state of the applications (`services/`) and its history | Restic |
| `/var/lib/nas-backup/staging` | Dumps, state bundle and `recovery-set.json` of the running backup | Exists only during the run; in each Restic snapshot |
| `/var/lib/nas-cloud-sync` | Result of the last run of each cloud sync task | Disposable |
| `/var/lib/nas-backup/data-restore.json` | The two places of the last `restore-data`, so that an interrupted one can be explained | Not needed |
| `/var/lib/victoriametrics` | Metrics history | Disposable or protect via dataset/backup policy |
| `/var/lib/grafana/grafana.db` | Mutable Grafana dashboard/UI state | Restic when enabled |
| `/var/lib/nas-alert` | Alerts that wait for the unlock or for ntfy | Disposable |
| `/var/lib/ntfy-sh` | Notification state | Restic when enabled |
| `<zfsRoot>/virtual-machines` | VM images | ZFS snapshots/Syncoid |
| `/boot`, `/etc/nixos`, `/etc/ssh`, machine identity | Boot and reconstruction state | `nas-boot-system` Restic job |

A Restic repository on the same ZFS pool protects against accidental changes but not against loss of the pool. When the pool is encrypted it also needs the key from the KeePassXC database, so it helps after a failure of the system disk only if a copy of that file exists elsewhere. Syncoid or another independent off-pool copy is required for that failure mode.
