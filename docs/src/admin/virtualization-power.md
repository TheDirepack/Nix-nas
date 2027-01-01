# Virtualization, UPS, Vaultwarden, and TFTP

## Virtualization

When enabled, Cockpit Machines manages libvirt/QEMU/KVM. VM disks default to the configured data-pool storage path (`<nas.storageRoot>/virtual-machines`). Configure bridges, software TPM, virtiofs, and the non-root QEMU policy through `nas.virtualization.*`.

## Container storage

The images and containers of applications are kept on the data pool, with or without virtualization. Podman container storage moves to `<storageRoot>/containers/storage`, and boot creates `/var/lib/containers` as a symlink to it. That symlink is only created when the path is absent. If an installation already has a non-empty `/var/lib/containers` directory (storage written before this layout), `nas-containers-storage-check.service` fails instead of letting Podman start against an empty graphroot. Migrate the old tree while Podman is stopped, then reboot so the symlink is created:

```bash
sudo install -d -m 0710 -o root -g root /tank/containers/storage
sudo cp -a --reflink=auto /var/lib/containers/. /tank/containers/storage/
sudo rm -rf --one-file-system /var/lib/containers
```

Adjust the destination to the configured storage root; `/tank` is the default.

## UPS

NUT owns UPS drivers, monitoring, network-server/client behavior, and shutdown policy. The page **Monitoring** of Cockpit shows the state of the UPS that powers the NAS, its battery and its load; `upsc` in a terminal shows every value. To control a UPS, for example to test its battery, use the tools of NUT with a user that you add under `power.ups.users`. The monitor credential must be boot-available because safe shutdown cannot depend on the KeePass database already being unlocked. Create it with `sudo nas-ups-init-password` before you enable the UPS on a running NAS; a network client uses the password of its server instead.

## Vaultwarden

Vaultwarden owns per-user vault data and clients; Authentik provides OIDC. The admin route requires administrator MFA. The web vault and the Bitwarden apps talk to Vaultwarden directly, without a sign-in of the NAS in front; only `/vault/admin` has one.

To cut off a person, disable the account in Authentik and also select **Disable** for the user in `/vault/admin`. Without `application.vaultwarden.access` a person cannot sign in again, but a browser or an app that is signed in already can stay so.

## TFTP

CopyParty provides the optional TFTP endpoint. It is disabled and anonymous read-only by default because TFTP has no login mechanism. CopyParty grants that access to its anonymous `*` VFS principal while the underlying directory stays owned by the service. Enabling anonymous writes is a significant trust decision and should be limited to an isolated trusted LAN.
