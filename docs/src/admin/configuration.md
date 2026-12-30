# Administrator configuration

`nas_admin` is the trusted appliance-superuser group. Administrative configuration is split by authority:

- **Cockpit:** appliance status, applications, storage (ZFS/Btrfs disks), services, networking, updates, schedules, and searchable help.
- **Authentik:** users, groups, MFA, application/provider policy, user attributes, application bindings, and superuser accounts.
- **CopyParty:** mutable volumes, paths, ACLs, flags, quotas, indexes, and share links.
- **Syncthing:** global device/folder inspection and advanced settings.
- **`/etc/nixos/machine/local.nix`:** the NixOS options of this machine. `sudo nas-rebuild switch` applies a change, `sudo nas-rebuild boot` at the next start.

## Installation checklist

The step-by-step walkthrough, with every `local.nix` item explained under [manual installation](installation.md#manual-step-3-edit-localnix), is in [Install and set up](installation.md). The installer image writes the needed items for you. Install first with `nas.installationReady = false` (the default); set `nas.installationReady = true` only after setup has created the pool and KeePass database and the items in [step 5](installation.md#step-5-harden-and-mark-the-installation-ready) are complete.

## Important option behavior

The base NAS module keeps optional applications disabled. Import the focused profiles under `modules/profiles/` for `core-storage`, `identity-sharing`, `observability`, or `virtualization`; the shipped `local.nix` demonstrates an explicit profile selection. The appliance release currently supports only `x86_64-linux`.

- An empty virtualization storage root uses the data pool's default (`<nas.storageRoot>/virtual-machines`).
- `hardware.cpuVendor = "auto"` selects the portable profile. Declared GPU vendors must match installed hardware and architecture.
- `memoryProfile` is `balanced`, `performance` or `low-memory`. It sets caches and intervals, not a limit.
- `networking.applicationVlanParent` names the trunk interface for applications with a `vlanId`.
- `identity.samlFormActionOrigins` lists external SAML providers that a sign-in form may post to.
- `desktop.enable` installs a local XFCE session. Nothing needs it.
- Storage encryption (native ZFS encryption, or per-disk LUKS2 beneath Btrfs) stores its key in KeePassXC and stages it under `/run` only while unlocked.
- Syncthing is LAN-oriented by default. User devices are managed through Authentik; the global Syncthing interface remains administrative.
- Vaultwarden defaults to sign-in through Authentik only. The Bitwarden apps use the same sign-in: enter `https://<nas-hostname>/vault` as the self-hosted server and choose single sign-on.
- `syncthing.enable`, `vaultwarden.enable` and `power.ups.web.enable` install the program. The application entry that gives it a route is created only on the first start of the NAS. When you turn one on later, add the application in Cockpit under **Managed services**; before you turn one off, remove its application there.
- TFTP is anonymous and disabled by default. Enabling writes is appropriate only on an isolated provisioning network.
- The NUT monitor password must be readable at boot because UPS shutdown cannot depend on KeePassXC activation.
- `autoUpdate.apply = false` fetches and validates reviewed revisions without deploying them automatically.
- `autoUpdate.apply = true` requires `update.externalProbeCommand`, an independent reachability probe, and `update.allowedSigners`. A manual Apply without the probe waits for the confirmation of an administrator. See [Maintenance](maintenance.md#updates).
- `backup.enable` installs Hangar. Repositories, passwords, and schedules are set there and not in Nix. Production readiness requires `backup.enable` or storage replication (`nas.zfsReplication.enable`, which replicates either ZFS or Btrfs); the health overview then shows whether a backup exists and where. See [Backups](backups.md#set-up-the-backup).
- `backup.restoreVerification` controls the scheduled isolated restore test and must point to disk-backed scratch storage outside `/run`.

See the focused networking, storage, backup, CopyParty, and virtualization/power pages for operational details.
