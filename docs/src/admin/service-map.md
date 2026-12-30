# Configuration and management map

Use this page when you are unsure where a setting belongs. Keeping one authority for each concern prevents drift and makes recovery predictable.

| Concern | Authority | Normal interface | Important state |
|---|---|---|---|
| Users, passwords, MFA, groups, app bindings | Authentik | `/identity/` | PostgreSQL and `/var/lib/authentik` |
| Trusted administrators | Authentik `nas_admin` | Authentik Directory | Explicit group membership |
| User application access | Authentik capability groups | Authentik Directory | Group membership |
| File volumes, ACLs, quotas, flags, shares | CopyParty | CopyParty UI/config volume | `/var/lib/copyparty/user.d`, CopyParty DBs |
| User file operations | CopyParty | `/shares/` | Data-pool paths (ZFS or Btrfs) |
| Personal Syncthing devices | Authentik user attribute | `/settings/syncthing` | `attributes.nasSyncthingDevices` |
| Global Syncthing configuration | Syncthing + NAS reconciler | `/syncthing/` | Syncthing config directory |
| Application lifecycle, runtime, routes, listeners, resources and network policy | Managed Services V2 | **NAS Overview** / `nas-managed-services-control` | `/var/lib/nas-control/services/` |
| Application capability object definitions | Managed Services V2 + Authentik | schema-driven service policy / Authentik | `application.<service>.<capability>` objects; assignments remain Authentik-owned |
| Storage pools, datasets/subvolumes, snapshots | ZFS (Sanoid/Syncoid) or Btrfs (`nas-storage` + optional LUKS2) | Cockpit ZFS/Disks + CLI | Pool metadata, `/var/lib/nas-storage` |
| Boot/appliance backup | Hangar with Restic | Hangar page in Cockpit + native systemd timer | Restic repository |
| Metrics collection | Telegraf | Declarative Nix configuration | systemd runtime state |
| Metrics history/query | VictoriaMetrics | `/victoriametrics/` with `nas.observability.diagnosticsWeb.enable`, otherwise loopback only | `/var/lib/victoriametrics` |
| Dashboards | Grafana | `/metrics/` | `/var/lib/grafana/data/grafana.db` |
| Alert evaluation | vmalert | declarative rules | VictoriaMetrics alert state |
| Alert routing, deduplication and inhibition | Alertmanager | `/alerts/` with `nas.observability.diagnosticsWeb.enable`, otherwise loopback only | Silences and sent notifications in `/var/lib/alertmanager`; native events in `/var/lib/nas-alert` |
| Push notification delivery | alertmanager-ntfy + ntfy | Port 2443, also from `/notifications/` | `/var/lib/ntfy-sh` plus runtime bridge credentials |
| Host network profiles | NetworkManager | Cockpit Networking | NetworkManager profiles |
| Per-application isolated network/VLAN/egress policy | Managed Services V2 | V2 desired state / schema-driven editor | `network` or `networkProfiles` in V2 desired state |
| Firewall policy | firewalld/nftables + V2 projection | Cockpit Networking / `firewall-cmd` for host policy; V2 for application listeners/egress | `/var/lib/nas-firewall` + V2 desired state |
| Containers | Podman | Cockpit Podman + V2 runtime policy | Podman storage + V2 desired state |
| Virtual machines | libvirt | Cockpit Machines + V2 runtime policy | Data-pool VM storage path + V2 desired state |
| UPS | NUT | Cockpit + NUT Web UI | NUT config and boot credential |
| Schedules of the appliance's own jobs | native systemd timers | Nix options / Cockpit systemd timer view | NixOS configuration |
| Schedules of application jobs | Managed Services V2 -> native systemd timers | V2 desired state / Cockpit systemd timer view | V2 desired state |
| Machine secrets and unlock | KeePassXC + `nas-secrets` | `/unlock/` page (locked, `nas_admin`) / CLI | KDBX + `/run/nas-secrets` |
| Deployment | `nas-update` + NixOS generations | **NAS Overview** / CLI | Git checkout and Nix profiles |
| Documentation | mdBook Cockpit package | **NAS Help** | generated from deployed release |

## Configuration layers

- **NixOS** decides what is installed and establishes safe declarative defaults.
- **Managed Services V2** owns mutable application desired state in `/var/lib/nas-control/services/`, with one file per application, and projects it into native runtime mechanisms.
- **Authentik** owns human identities, groups, capability assignments, passwords, MFA, and application bindings.
- **Upstream application UIs** own mutable application-specific settings that do not belong in cross-cutting V2 policy.
- **NAS Overview** provides status, navigation, reviewed host actions, and locked-state recovery.
- **Generated documentation** is reference material. Edit the owning source or configuration instead.
