# Install and set up your NAS

This walkthrough takes a competent Linux administrator from a blank machine to a working NAS without assuming prior NixOS or ZFS fluency. Jargon is explained where it first appears, and deep mechanics stay in the linked pages.

## What you will end up with

A NAS that boots **locked** and stays that way until you enter a KeePass database password. Unlocking starts the protected stack (Cockpit for administration, Authentik for sign-in, CopyParty for files), reached through the browser over HTTPS. Your ZFS storage pool is created only during guided setup, so no disk is ever formatted behind your back.

## Before you begin

Have everything on this list before starting:

- An `x86_64-linux` machine (the only architecture this release supports) with a network cable to your LAN. The QEMU-tested install used 8 GiB of RAM and an 8 GiB swap file on the new root; with less memory, create the swap file from [Phase 4](#phase-4-install-nixos) before installing.
- One boot disk for the operating system, plus separate, empty data disks for storage. Setup erases the data disks you select and never touches the others.
- A second computer on the same LAN with a web browser.
- The release source archive (`Nix OS NAS <version> source.zip`) or a `git clone` of the repository at the release tag, reachable from the installer environment (for example by `scp` from the second computer, or by downloading it on the installer).
- The NixOS **26.11** minimal installer image for `x86_64-linux`, from [nixos.org/download](https://nixos.org/download/) (the tested image is `https://channels.nixos.org/nixos-26.11/latest-nixos-minimal-x86_64-linux.iso`; verify it against the `.sha256` file published next to it), written to a USB stick. Boot it in the same firmware mode you want to install: UEFI uses systemd-boot, legacy BIOS uses GRUB.
- Internet access from the installer. The install downloads the whole appliance from the NixOS binary cache and the flake inputs from GitHub.
- An administrator SSH public key (for recovery access while the NAS is locked).
- Somewhere offline, such as paper or an encrypted note, to record recovery material.

## The process at a glance

1. [Boot the installer and prepare the source](#phase-1-boot-the-installer-and-prepare-the-source).
2. [Partition the OS disk and generate the hardware configuration](#phase-2-partition-the-os-disk).
3. [Edit `local.nix`](#phase-3-edit-localnix).
4. [Install NixOS and reboot](#phase-4-install-nixos).
5. [Complete guided setup in the browser](#phase-5-complete-guided-setup).
6. [Reboot, unlock, and finish](#phase-6-reboot-and-unlock).
7. [Optional: harden and mark the installation ready](#phase-7-harden-and-mark-the-installation-ready).

The installation is deliberately two-pass. The first pass installs with `nas.installationReady = false` and `nas.zfsImportAtBoot = false`, because the data pool and the KeePass database do not exist until the wizard creates them. The strict readiness checks are switched on in the second pass, after setup.

## Phase 1: Boot the installer and prepare the source

1. Boot the NixOS installer USB, log in (the minimal image logs in as `nixos` without a password), and become root:

   ```console
   sudo -i
   ```

2. Confirm the network works (`ping -c1 nixos.org`). On a wired LAN it normally works through DHCP; for Wi-Fi follow the NixOS installer manual.

3. Enable flakes for this shell and put the source somewhere under `/root`. The release archive contains a single top-level directory, `nixos-nas-<version>/`, so extract it and move that directory into place rather than extracting into `/root/nixos-nas` directly:

   ```console
   export NIX_CONFIG="experimental-features = nix-command flakes"
   unzip "Nix OS NAS <version> source.zip" -d /root
   mv /root/nixos-nas-*/ /root/nixos-nas
   cd /root/nixos-nas
   ```

   If the installer image does not provide `unzip`, run the same extraction through `nix run nixpkgs#unzip -- ...`; the installer needs internet access anyway. Alternatively, clone the repository and check out the release tag. Keep the `.git` directory if you cloned: `nas-update` requires a git checkout.

4. Note the name of the network interface that is plugged into your LAN and a stable identifier for each disk:

   ```console
   ip -br link
   ls -l /dev/disk/by-id/
   ```

   Use `/dev/disk/by-id/...` paths, never `/dev/sdX`, for anything destructive.

## Phase 2: Partition the OS disk

Format **only the OS disk**. This step erases it. Confirm the `by-id` path resolves to the disk you intend (`lsblk`) before running anything. The data disks stay untouched; the wizard creates the pool on them later. This layout has no redundancy: when the OS disk fails, the NAS is down until you reinstall it and restore the [system backup](backups.md) and the copy of the KeePassXC database.

The commands below are the tested layout for a legacy-BIOS install (`tests/vm/install-system.sh`); the UEFI variant follows the standard NixOS manual layout and has not been exercised by this project's QEMU tests. Replace `OS` with your disk's `by-id` path:

```console
OS=/dev/disk/by-id/REPLACE_WITH_OS_DISK_ID
wipefs --all --force "$OS"
```

Legacy BIOS (GRUB):

```console
parted --script "$OS" mklabel msdos mkpart primary ext4 1MiB 100% set 1 boot on
udevadm settle
mkfs.ext4 -L nixos "$OS-part1"
mount "$OS-part1" /mnt
```

UEFI (systemd-boot):

```console
parted --script "$OS" mklabel gpt mkpart ESP fat32 1MiB 1GiB set 1 esp on mkpart root ext4 1GiB 100%
udevadm settle
mkfs.fat -F 32 -n BOOT "$OS-part1"
mkfs.ext4 -L nixos "$OS-part2"
mount "$OS-part2" /mnt
mkdir -p /mnt/boot
mount -o umask=0077 "$OS-part1" /mnt/boot
```

If you prefer [Disko](storage-recovery.md), the reviewed example is `installation/disko-os-disk-example.nix` (UEFI only). Replace the placeholder device, read what it will do, and run it from the installer, from the repository root, with `nix --experimental-features "nix-command flakes" run github:nix-community/disko/latest -- --mode destroy,format,mount installation/disko-os-disk-example.nix`. This repository does not import Disko into the NixOS configuration, so the next step still generates the filesystem entries from the mounted disk. The pool-layout worksheet in `installation/pool-layout.md` helps you record the intended data layout.

With the OS disk mounted on `/mnt`, generate the hardware configuration into the repository, replacing the shipped placeholder:

```console
cd /root/nixos-nas
nixos-generate-config --root /mnt --show-hardware-config > hardware-configuration.nix
```

Read the file. It must contain `fileSystems."/"` (and `fileSystems."/boot"` for UEFI) and no leftover placeholder text.

## Phase 3: Edit `local.nix`

`local.nix` holds the installation-specific settings. The shipped file already selects the `core-storage`, `identity-sharing` and `observability` profiles. Make these edits; leave `nas.installationReady = false` and `nas.zfsImportAtBoot = false` for now.

1. **Set `networking.hostId`.** The shipped value is the placeholder `00000000`. Derive a unique eight-hex-digit value once:

   ```console
   head -c 8 /etc/machine-id
   ```

   Write it down with your recovery material. It must never change after the pool is created or imported.

2. **Set `nas.trustedInterfaces`** to the LAN interface from `ip -br link`, for example `[ "enp1s0" ]`. These are the only interfaces allowed to reach SSH, HTTPS and mDNS. The shipped empty list is fail-closed: the installed NAS would not answer on the network at all, so the wizard would be unreachable.

3. **Configure the boot loader** for your firmware. For UEFI:

   ```nix
   boot.loader.systemd-boot.enable = true;
   boot.loader.efi.canTouchEfiVariables = true;
   ```

   For legacy BIOS, leave systemd-boot disabled and use the same disk path you formatted:

   ```nix
   boot.loader.grub.enable = true;
   boot.loader.grub.device = "/dev/disk/by-id/REPLACE_WITH_OS_DISK_ID";
   ```

4. **Declare a recovery administrator with an SSH key.** While the NAS is locked, the administrator you create in the wizard has its home on the (locked) ZFS dataset, so SSH key recovery needs an account whose home is on the system disk. The tested layout declares one in Nix. Choose a username **different from the one you will enter in the wizard**: setup refuses a wizard administrator whose home is not on the ZFS dataset. SSH accepts only members of `nas-administrators`, and `sudo` requires membership of `wheel` plus a password. Declare that password with `hashedPasswordFile`, never an inline `hashedPassword`: Nix store paths are world-readable, so an inline hash of a guessable recovery password can be copied out and cracked offline for `sudo`. Generate a strong, unique hash with `nix run nixpkgs#mkpasswd -- -m sha-512` and store it in the root-only file Phase 4 creates before installing:

   ```nix
   users.users.recovery = {
     isNormalUser = true;
     extraGroups = [ "wheel" "nas-administrators" "nas-operations" ];
     hashedPasswordFile = "/var/lib/nas/recovery-password-hash";
     openssh.authorizedKeys.keys = [ "ssh-ed25519 AAAA... you@example" ];
   };
   ```

5. **Optional names.** `networking.hostName` (default `nas`) decides the browser address `https://<hostName>.local/`. The pool and dataset names default to `nas.zfsPool = "tank"`, `nas.zfsDataset = "tank/nas"`, `nas.zfsRoot = "/tank"`; setup creates exactly these.

Other options (`nas.autoUpdate`, backups, UPS, virtualization and so on) can wait until after setup; see [Administrator configuration](configuration.md).

## Phase 4: Install NixOS

If the machine has less than 8 GiB of RAM, give the install build swap first. The QEMU-tested installer uses the same 8 GiB file, and the appliance needs no swap configuration afterwards:

```console
fallocate -l 8G /mnt/swapfile
chmod 0600 /mnt/swapfile
mkswap /mnt/swapfile
swapon /mnt/swapfile
```

Write the recovery user's password hash into the root-only file its `hashedPasswordFile` names (Phase 3). `nixos-install` activates that file, and it persists as `/var/lib/nas/recovery-password-hash` on the installed system:

```console
install -d -m 0700 /mnt/var/lib/nas
nix run nixpkgs#mkpasswd -- -m sha-512 > /mnt/var/lib/nas/recovery-password-hash
chmod 0600 /mnt/var/lib/nas/recovery-password-hash
```

Then copy the edited source to its permanent location on the new system and install from that copy. `nas.configurationDir` defaults to `/etc/nixos/nixos-nas`, and `nas-update` and later rebuilds read the configuration there:

```console
mkdir -p /mnt/etc/nixos
cp -a /root/nixos-nas /mnt/etc/nixos/nixos-nas
nixos-install --root /mnt --flake path:/mnt/etc/nixos/nixos-nas#nas --no-root-passwd
bash /mnt/etc/nixos/nixos-nas/scripts/enroll-installation.sh /mnt
```

`.#nas` means "the configuration named `nas` in this repository's `flake.nix`". The install builds a large closure and takes a long time. `--no-root-passwd` keeps the root account locked. Run enrollment once from the installer on the newly installed system disk. For an existing appliance, follow [Recover missing setup evidence](storage-recovery.md#recover-missing-setup-evidence) before attempting first start. Then reboot into the installed system and remove the USB stick:

```console
reboot
```

## Phase 5: Complete guided setup

On first boot the NAS creates a temporary Linux login `akadmin` and a separate temporary Authentik login `akadmin`. Both are retired by setup.

1. **Find the address.** At the NAS console sign in as `akadmin`. The Linux password is `nas-admin-first-boot`, the value of `bootstrapPassword` in `modules/nas/internal/base.nix`. Linux forces you to choose a new password at this first login. Then run `ip -br addr` to see the IP address.

2. **Make the name resolve.** Caddy answers only the hostname `nas.identity.publicHost` (default `<hostName>.local`, published by mDNS on the trusted interface). Browsing to the IP address does not work. If the second computer cannot resolve `nas.local`, add `<IP> nas.local` to its hosts file, or set `nas.identity.publicHost` to a name your DNS resolves and rebuild.

3. **Read the Authentik bootstrap password** at the console (it is random per installation):

   ```console
   sudo sed -n 's/^AUTHENTIK_BOOTSTRAP_PASSWORD=//p' /var/lib/nas-control-plane/authentik-credentials/environment
   ```

   Do not share the whole file; see [First start](first-run.md) for what it contains.

4. **Open the wizard.** Browse to `https://nas.local/setup/` (use your hostname). The certificate comes from Caddy's internal CA, so the browser warns on first visit. Install the NAS CA certificate as a trusted root on the second computer **before** signing in: copy `/var/lib/caddy/.local/share/caddy/pki/authorities/local/root.crt` to that computer over a trusted channel (SSH to the recovery account from Phase 3, with `sudo` if needed), then import it into that computer's trust store. Every other device that opens the NAS needs the same file: on iOS and iPadOS send it with AirDrop or a USB stick, install the profile, and enable it under Settings > General > About > Certificate Trust Settings; on Android install it under Settings > Security > Encryption & credentials > CA certificate. Do not accept the warning instead: an attacker on the LAN can impersonate the NAS, and the wizard submits the Authentik and KeePassXC passwords on this connection. Sign in to Authentik as `akadmin` with the password from step 3.

5. **Step 1, Admin Account.** Choose the permanent administrator: a lowercase username (`[a-z_][a-z0-9_-]{0,31}`, not `akadmin`, not the Nix-declared recovery user), full name, email, and a password of at least 12 characters. Also choose the **KeePassXC database password**: at least 16 characters, at least 6 different characters, and different from the administrator password. It is the only protection for the storage encryption key and every service secret, and it is asked for at every unlock. Record it offline now; there is no recovery if it is lost.

6. **Step 2, Storage.** Tick the data disks, choose the pool layout (single, mirror, raidz1/2/3, stripe), and select **Review storage plan**. Mounted, swap-backed and read-only disks are unavailable. Check the listed devices, keep **encrypt the ZFS data partition** ticked (recommended), and tick the destructive confirmation. Nothing is formatted until step 3.

7. **Step 3, Confirm and Reboot.** Review the summary (the wizard submits the plan digest and the exact device list itself), select **Run setup**, and wait for it to finish; it reports progress and can be resumed after a refresh. When it completes, select **Reboot now** (or **Request reboot access** first if the page was reloaded). If setup fails, see [First start](first-run.md) for the journal and recovery commands, and `sudo nas-setup status`.

The wizard writes its storage plan to the root-owned `/var/lib/nas-first-start/first-run.json`. Until setup starts, it replaces only the storage part of an existing plan. For a preconfigured installation, set `nas.firstStart.configFile` to a reviewed root-owned file based on `setup/first-run.example.json` (see [First start](first-run.md)). The wizard still collects the passwords. Example mirror storage plan:

```json
{
  "storage": {
    "createPool": true,
    "devices": [
      "/dev/disk/by-id/ata-EXACT_DISK_0",
      "/dev/disk/by-id/ata-EXACT_DISK_1"
    ],
    "topology": "mirror",
    "wipeDevices": true,
    "ashift": 12
  }
}
```

Setup rebuilds Authentik and PostgreSQL on the system partition, creates your permanent Authentik and ZFS-backed Linux administrator, and removes both temporary identities. The permanent administrator's home is `/tank/homes/<username>`.

## Phase 6: Reboot and unlock

After the reboot the NAS is **locked** by design: only Authentik sign-in and the unlock page are served. With the default `nas.zfsImportAtBoot = false` the ZFS pool is not imported at boot; unlocking imports it (`zpool import -N`, never forced) before loading its key.

1. **Unlock.** Browse to `https://nas.local/`, sign in as the administrator you created, and enter the KeePass database password on `/unlock/`, or run `sudo nas-secrets activate` at the console. See [Locked-state unlock](../locked-unlock.md).

2. **Sign in** at `https://nas.local/cockpit/` with the same administrator. Never use `akadmin` again.

3. **Copy the KeePassXC database off the NAS now.** `/var/lib/nas-control-plane/nas-secrets/NAS.kdbx` is on the system disk and holds the only copy of the storage key. If that disk fails and you have no copy, nobody can read the pool again. Copy the file over SSH to another computer or a USB stick, and export the raw key as a second way in with `sudo nas-zfs-export-recovery-key /root/zfs-recovery-key`; move that file off the NAS and delete it there. Repeat the copy after every change of a secret.

4. **Record the other recovery material** offline, as listed in the [Recovery runbook](../reference/project-RECOVERY.md): host ID, `/dev/disk/by-id/...` paths, exact pool topology, the KeePassXC password, backup snapshot IDs, and Authentik recovery material. Update it after every storage or identity change.

`sudo nas-secrets status` reports the runtime token state. Setup already provisions the scoped Authentik API token and retires the bootstrap credentials, so no token step is required unless the status shows a warning; then follow the [Authentik token procedure](authentik.md#service-token).

## Phase 7: Harden and mark the installation ready

`nas.installationReady = true` is the strict production gate. It is not needed to run the appliance, and enabling it before setup breaks setup: its boot-time input check requires the KeePass database file to exist before the protected services start, and it requires `nas.zfsImportAtBoot = true` for a pool that setup has not created yet. Enable it only when all of this is true, then rebuild with `sudo nixos-rebuild switch --flake /etc/nixos/nixos-nas#nas`:

- `networking.hostId` is a unique value other than the placeholder, `nas.trustedInterfaces` is set, a root filesystem and boot loader are declared, and `nas.zfsImportAtBoot = true`.
- Backups are configured deliberately: an off-pool Restic repository (`nas.backup.enable = true` with `nas.backup.repositoryFile` and `nas.backup.passwordFile` naming private files that exist at boot, by default in `/var/lib/nas-backup`) or `nas.zfsReplication.enable`. See [Backups](backups.md#off-pool-repository).
- Recovery access exists: an administrator SSH key in Nix (Phase 3), or `nas.hostPolicy.consoleRecoveryVerified = true` after you tested console/KVM recovery.
- If you turned ZFS encryption off, `nas.zfsEncryption.acknowledgeUnencrypted = true`.

Then see [Maintenance](maintenance.md#updates) before enabling automatic updates.

## Where to go next

- [Administrator configuration](configuration.md) — option behavior notes for encryption, Syncthing, backups, and more.
- [First start](first-run.md) — the complete setup-state reference, commands, and safeguards.
- [Storage installation and recovery](storage-recovery.md) — Disko examples and the rules to follow before formatting anything.
- [Locked-state unlock](../locked-unlock.md) — the everyday unlock transaction.
- [Configuration and management map](service-map.md) — which interface owns which setting.
- [Generated command help](../reference/commands.md) — every NAS command and option.
- [Recovery runbook](../reference/project-RECOVERY.md) — what to do when something breaks.

## If something goes wrong

Protected services stay stopped until secrets and storage checks succeed; this is intentional. While locked, a `nas_admin` member can sign in and unlock at `/unlock/`. If that page is unavailable or activation fails, recover from the local console, SSH with a provisioned recovery key, or hardware KVM using `sudo nas-secrets activate`, then follow the [Recovery runbook](../reference/project-RECOVERY.md) if the failure persists.
