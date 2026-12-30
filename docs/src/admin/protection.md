# Protection of data and credentials

This page says what a stolen disk, an old backup or a retired account can give away, and where every credential lives.

## What storage encryption covers

Storage encryption (native ZFS encryption, or per-disk LUKS2 beneath Btrfs) covers the files on the data pool: shares, home directories, virtual machines, and application data. On ZFS, dataset names, sizes, and snapshot names stay readable in pool metadata; on Btrfs with LUKS2, each member's LUKS2 header (including the pool label) stays readable. Encryption protects a pool that is **off or locked**. While the NAS is unlocked, the key is in memory and root can read everything.

It covers **nothing on the system disk**. The appliance does not encrypt that disk. Whoever has it can read:

| On the system disk | What it gives away |
|---|---|
| `/var/lib/nas-control-plane/nas-secrets/NAS.kdbx`, and every `NAS.kdbx.replaced-*` beside it | The encrypted password database. Its password is then the only protection, and guessing has no limit. |
| `/var/lib/nas-storage/luks-headers/<pool>/<uuid>.hdr.gz` | Gzip copy of the raw LUKS2 header for each encrypted Btrfs pool member. The label, UUID, and cipher metadata are readable; the keyslot protects the volume key (opened with the pool key in `NAS.kdbx`). Protect the copy like other key metadata. |
| PostgreSQL and `/var/lib/authentik` | Users, email addresses, groups, password hashes, and MFA enrollments of Authentik |
| `/var/lib/nas-control-plane/authentik-credentials/outpost-token` | A token that can only read the outpost configuration |
| `/etc/ssh`, `/var/lib/caddy`, `/etc/shadow` | SSH host keys, the private key of the internal CA, the password hashes of the Linux accounts |
| `/etc/NetworkManager/system-connections`, `/var/lib/syncthing` | Wi-Fi and VPN credentials, the Syncthing device key |
| `/var/lib/nas-control-plane/backup-secrets/NAS-backup.kdbx` | The encrypted database with the passwords and sign-ins of the backups. Its key is random and only in `NAS.kdbx`. |
| `/var/log`, the configuration in `/etc/nixos` | Names, addresses and times of use |

If this matters, encrypt the system disk with LUKS in a [manual installation](installation.md#manual-installation-for-advanced-users), and accept that somebody must enter its password at each start. The installer and the Disko example do not do this, and it is not part of the tested appliance. A NAS that must start without you cannot protect its system disk from someone who takes the whole machine.

## Profiles

| Profile | Settings | Protects against | Does not protect against |
|---|---|---|---|
| **Standard** | Encryption off in the wizard | Users without permission, other devices in the network | Anyone who holds a data disk or the system disk |
| **Encrypted** (default) | Encryption on in the wizard | A lost or returned data disk; a stolen NAS whose KeePassXC password is strong | Reading the system disk, see above; root on the unlocked NAS |
| **Hardened** | Encrypted, plus the [installation-ready gate](installation.md#step-5-harden-and-mark-the-installation-ready), an off-pool backup, an SSH key or a tested console for recovery, and MFA for every `nas_admin` | Also mistakes in the installation and the loss of one machine | The same limits as *Encrypted*: this profile does not encrypt the system disk |
| **Development** | `nas.installationReady = false`, VM disks, test credentials | Nothing. Never put real data on it. | — |
| **Recovery** | A NAS that is locked, or a host that you rebuild with `nas.installationReady = false` | The pool stays locked until you enter the KeePassXC password | Someone at the console with the KDBX file and its password |

`sudo nas-doctor` shows as `storage.encryption` whether the dataset is encrypted. The installation-ready gate checks the other settings of the hardened profile when you build the system. No command can check MFA, the strength of the KeePassXC password or a copy of the KDBX elsewhere; these stay with you.

## Credentials

**KeePassXC** means an entry in `NAS.kdbx`. An activation copies the entries it needs to `/run/nas-secrets`, which is in memory and goes away with `sudo nas-secrets stop` or a restart. The backup of the NAS contains the KDBX file, and the restore of an entry is the restore of that file, as the [recovery runbook](../reference/project-RECOVERY.md) describes.

### Credentials of the owner

| Credential | Kept in | Used for | Change | Retired | Restore |
|---|---|---|---|---|---|
| KeePassXC database password | Your memory or an offline record only | Every unlock | Change it in KeePassXC. Old copies of the file still open with the old password. | Never | Impossible. Without it and without an exported storage recovery key the pool is lost. |
| Optional KeePassXC key file | `nas.secrets.keepassKeyFile` | With the password | In KeePassXC, then replace the file | Never | From its own copy; the backup has one too |
| Administrator password in Authentik | Authentik (hash) | Browser sign-in, Cockpit | In Authentik | Disable the account | Another `nas_admin`, or the Authentik database |
| Administrator password in Linux | `/etc/shadow` (hash) | Console, `sudo` | `passwd` | With the account | From the recovery login |
| Recovery login | `/var/lib/nas/recovery-password-hash` or your SSH key in the configuration | Console or SSH when Authentik is down | Change the password with `passwd` as that user; the file only sets it when the account is created. Replace the key in the configuration, then rebuild | Remove it from the configuration | From the backup or your key |

### Credentials of the first start

| Credential | Kept in | Used for | Retired |
|---|---|---|---|
| Linux password of `akadmin` | Shown on the local console, in memory only | One console login, which must replace it | Each start replaces it until you choose your own. Setup deletes the account. |
| Authentik password, API token and secret key of the first start | `/var/lib/nas-control-plane/authentik-credentials/` | Sign-in to the wizard, creation of the identities | Setup replaces the password and retires the `akadmin` identity. The first activation after setup stores a new secret key in KeePassXC and deletes the files `environment` and `api-token`. Until that activation, the key of the first start is on the system disk. |
| Setup capability | The open wizard page; the NAS stores only a hash | Progress and the final restart | After 30 minutes without use, with a newer one, or with the restart |
| Password verifier of the setup journal | `/var/lib/nas-setup/first-start-journal.json` | Detects other passwords when setup resumes | When setup completes. It covers the KeePassXC and the administrator password together, so it does not help to guess one alone. |

### Credentials of the services

To replace an entry that says *new entry*, delete it in KeePassXC, then run `sudo nas-secrets init` and `sudo nas-secrets activate`.

| KeePassXC entry | Used by | Change | Effect of a change or a loss |
|---|---|---|---|
| `storage-key` | ZFS or LUKS2 (for Btrfs), at each unlock | No supported command | A lost key means a lost pool. Export it with `sudo nas-storage export-recovery-key` and keep it offline. |
| `storage-layout` | Operator recovery record describing how the pool is built | Automatic, at the first unlock after a pool change | None; the next unlock writes it again |
| `authentik-secret-key` | Authentik | Automatic, once, after setup | All sessions end |
| `authentik-api-token` | `nas-identity-sync` | `sudo nas-secrets set-authentik-token`; see [service token](authentik.md#service-token) | Revoke the old token in Authentik |
| `authentik-outpost-token` | Caddy's forward-auth check, including while locked | Follow [service token](authentik.md#service-token) | Sign-in stops working until it matches Authentik again |
| `backup-secrets-key` | The database holding backup passwords | Do not replace it; see [Backups](backups.md#where-the-passwords-are) | Repositories must be entered again in Hangar |
| `state-bundle-signing-key` | `nas-state` | New entry | Bundles authenticated with the old key are refused |
| `grafana-secret-key` | Grafana | New entry | Passwords of data sources stored in Grafana must be entered again |
| `ntfy-admin-password`, `ntfy-alert-topic` | ntfy and the alerts | New entry | Subscribe your devices again |
| `nut-webgui-server-key` | The UPS page | New entry | Its sessions end |
| `application-sign-in-key` | Applications that sign users in through Authentik (OIDC, LDAP outpost, HTTP Basic proxy outpost) and applications that take their accounts through SCIM | New entry | None after the activation; the secrets of all these applications and the V2 outpost tokens change together |
| `cloud-sync-rclone-config` | [Cloud sync](cloud-sync.md) | `sudo nas-secrets set-cloud-sync-config` | Tasks refuse to run while it is missing. Revoke the old keys at the provider. |
| `tailscale-auth-key`, `netbird-setup-key` | [Remote access](remote-access.md), once, to register the NAS | `sudo nas-secrets set-tailscale-auth-key` or `set-netbird-setup-key` | None while the NAS is registered. Revoke the old key at the control server. |
| `vaultwarden-admin` | The administration page of Vaultwarden | New entry | None; the NAS passes on only a hash |

### Credentials on the system disk

| Credential | Used by | Change | Restore |
|---|---|---|---|
| `nas.power.ups.passwordFile` | The UPS service | Replace the file and restart | Create a new one |
| `/etc/ssh` host keys | SSH | Delete them and restart; clients warn once | Backup |
| Internal CA in `/var/lib/caddy` | HTTPS | Delete it; every device must trust the new certificate | Backup |

### Credentials of the backups

The passwords of the repositories and the sign-ins of cloud services are in `NAS-backup.kdbx`. Change a password with **Hangar**, and the access key at the service that issued it. **You cannot restore them from the backup**, because you need them to open it. [Keep them outside the NAS](backups.md#what-to-keep-outside-the-nas).

After a disk or a backup gets into other hands, treat everything it contained as known: change the KeePassXC password **and** the entries it protected, because the old file still opens with the old password.
