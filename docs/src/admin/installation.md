# Install and set up your NAS

This guide leads from an empty machine to a working NAS. You write the installer image to a USB stick, answer a few questions on the machine, and finish the setup in a browser. You do not need to know NixOS, ZFS, or Btrfs.

## What you will end up with

A NAS that boots **locked** and stays that way until you enter a KeePass database password. Unlocking starts the protected stack (Cockpit for administration, Authentik for sign-in, CopyParty for files), reached through the browser over HTTPS. Your storage pool (ZFS, or Btrfs with optional LUKS2 encryption) is created only during guided setup, so no data disk is formatted before you confirm it there.

## Before you begin

Have everything on this list before starting:

- An `x86_64-linux` machine with a network cable to your home network and at least 8 GiB of RAM. The tested machine has 8 GiB. Wi-Fi is not supported by the installer.
- One system disk of at least 32 GiB, plus separate, empty data disks for storage.
- A screen and a keyboard on that machine, or its first serial port (115200 baud).
- Internet access for that machine. The image holds only the parts that this project builds. The installer downloads the rest from the NixOS binary cache.
- A USB stick of at least 4 GB. Everything on it will be lost.
- A second computer on the same network with a web browser.
- Somewhere offline, such as paper or an encrypted note, to record recovery material.
- Recommended: a public SSH key, for access to the NAS while it is locked.

## The process at a glance

1. [Write the installer to a USB stick](#step-1-write-the-installer-to-a-usb-stick).
2. [Install the NAS on the system disk](#step-2-install-the-nas).
3. [Complete guided setup in the browser](#step-3-complete-guided-setup).
4. [Reboot, unlock, and finish](#step-4-reboot-and-unlock).
5. [Optional: harden and mark the installation ready](#step-5-harden-and-mark-the-installation-ready).

If the installer does not fit your machine, use the [manual installation](#manual-installation-for-advanced-users) instead of steps 1 and 2.

## Step 1: Write the installer to a USB stick

1. Download `nixos-nas-<version>-installer.iso` and the file with the same name and `.sha256` from the [newest release](https://github.com/TheDirepack/Nix-nas/releases).

2. Check the download. On Linux:

   ```console
   sha256sum --check nixos-nas-<version>-installer.iso.sha256
   ```

   On macOS use `shasum -a 256`, on Windows `Get-FileHash` in PowerShell, and compare the result with the `.sha256` file. The checksum finds a damaged download. To check that this project built the image, run `gh attestation verify nixos-nas-<version>-installer.iso --repo TheDirepack/Nix-nas`.

3. Write the image to the stick, not to a partition of it. On Windows and macOS use a program that writes raw images, such as balenaEtcher, or Rufus in its "DD image" mode. On Linux find the stick with `lsblk` and write to the whole device:

   ```console
   sudo dd if=nixos-nas-<version>-installer.iso of=/dev/REPLACE_WITH_THE_STICK bs=4M conv=fsync status=progress
   ```

## Step 2: Install the NAS

1. Put the stick into the machine and start from it. The image starts with UEFI and with legacy BIOS; the NAS is installed for the mode in which the stick was started. Turn Secure Boot off: the image is not signed for it.

2. The installer starts by itself on the screen and on the first serial port. It opens no network port. Type `q` at a question to stop and get a shell; `nas-installer` starts it again. For a fixed network address, set the address with `nmtui` in that shell.

3. Answer the questions:

   | Question | Answer |
   |---|---|
   | System disk | The number of the disk for the operating system. The list shows size, model, serial number and present contents. The installer refuses its own stick, a disk in use, a read-only disk, a disk below 32 GiB, a host-managed SMR disk, and a disk without a stable name. |
   | Network interface | The interface with the cable to your home network. Only this interface may reach the pages, SSH and the file shares. |
   | Name of the NAS | The browser address becomes `https://<name>.local/`. |
   | Recovery administrator | A Linux account that can repair the NAS while it is locked. Use **another name** than for the administrator that you create in the browser in step 3. |
   | Password | At least 12 characters. `sudo` and the console ask for it. |
   | SSH key | A public key, for example `ssh-ed25519 AAAA...`. Without one, the recovery account works only at the console. |

4. The installer now checks the whole configuration. Nothing is erased yet.

5. Read the review. Compare the serial number with the label of the disk, then type `ERASE` and that serial number. For a disk that belongs to a storage pool, an array or a volume group, type a second confirmation as well: other disks of that group may lose their data. The installer reads the disk again before it writes. If anything about the disk changed, it stops.

6. Wait. The installer creates the partitions, downloads the system and installs it. This takes from 10 minutes to an hour, depending on your connection. If it fails after the disk was erased, correct the problem and run `nas-installer` again.

7. Record the host ID from the review with your recovery material. Remove the stick and press Enter to restart.

The system disk has no redundancy: when it fails, the NAS is down until you reinstall it and restore the [system backup](backups.md) and the copy of the KeePassXC database. Your answers are in `/etc/nixos/machine/local.nix`, in the marked part; change that file and run `sudo nas-rebuild switch` for other settings. The program of the NAS is in `/etc/nixos/nixos-nas`. Do not change files there: [updates](maintenance.md#updates) replace them. The password is not in it: only its hash is stored, in `/var/lib/nas/recovery-password-hash`, which only root can read.

## Step 3: Complete guided setup

On first boot the NAS creates a temporary Linux login `akadmin` and a separate temporary Authentik login `akadmin`. Both are retired by setup.

1. **Find the address.** At the NAS console sign in as `akadmin`. The console shows the random Linux password above the login prompt. Linux forces you to choose a new password at this first login. Then run `ip -br addr` to see the IP address.

2. **Make the name resolve.** Caddy answers only the hostname `nas.identity.publicHost` (default `<hostName>.local`, published by mDNS on the trusted interface). Browsing to the IP address does not work. If the second computer cannot resolve `nas.local`, add `<IP> nas.local` to its hosts file, or set `nas.identity.publicHost` to a name your DNS resolves in `/etc/nixos/machine/local.nix` and run `sudo nas-rebuild switch`.

3. **Read the Authentik bootstrap password** at the console (it is random per installation):

   ```console
   sudo sed -n 's/^AUTHENTIK_BOOTSTRAP_PASSWORD=//p' /var/lib/nas-control-plane/authentik-credentials/environment
   ```

   Do not share the whole file; see [First start](first-start.md) for what it contains.

4. **Open the wizard.** Browse to `https://nas.local/setup/` (use your hostname). The certificate comes from Caddy's internal CA, so the browser warns on first visit. Install the NAS CA certificate as a trusted root on the second computer **before** signing in: copy `/var/lib/caddy/.local/share/caddy/pki/authorities/local/root.crt` to that computer over a trusted channel (SSH to the recovery account, with `sudo` if needed), then import it into that computer's trust store. Every other device that opens the NAS needs the same file, which the **Operations** page of Cockpit offers later as a download: on iOS and iPadOS send it with AirDrop or a USB stick, install the profile, and enable it under Settings > General > About > Certificate Trust Settings; on Android install it under Settings > Security > Encryption & credentials > CA certificate. Do not accept the warning instead: an attacker on the LAN can impersonate the NAS, and the wizard submits the Authentik and KeePassXC passwords on this connection. Sign in to Authentik as `akadmin` with the password from step 3.

5. **Step 1, Admin Account.** Choose the permanent administrator: a lowercase username (`[a-z][a-z0-9_-]{0,31}`, not `akadmin`, not the Nix-declared recovery user), full name, email, and a password of at least 12 characters with at least 6 different characters. Also choose the **KeePassXC database password**: at least 16 characters, at least 6 different characters, and different from the administrator password. It is the only protection for the storage encryption key and every service secret, and it is asked for at every unlock. Record it offline now; there is no recovery if it is lost.

6. **Step 2, Storage.** The wizard proposes ZFS or Btrfs pools for empty disks (including mixed-size Btrfs RAID1 presets), showing usable space and how many disks may fail, and selects the recommended one. Open **Advanced** to choose the backend (`zfs` or `btrfs`), other disks, another layout (`single`, `mirror`/`raid1`, `raidz1/2/3`, `raid1c3`, `raid1c4`, `raid10`, `stripe`), the pool name, the dataset or subvolume, or the cipher. A combination that cannot work is refused with the reason and the disk. Mounted, swap-backed, and read-only disks are unavailable, and a disk that holds data is never part of a proposal. If the disks hold a ZFS pool already, see [Use an existing ZFS pool](existing-pool.md). Select **Review storage plan**, check the listed devices, keep **Encrypt the data** ticked (recommended), and tick the destructive confirmation. Nothing is formatted until step 3.

7. **Step 3, Confirm and Reboot.** Review the summary (the wizard submits the plan digest and the exact device list itself), select **Run setup**, and wait for it to finish; it reports progress and can be resumed after a refresh. When it completes, select **Reboot now** (or **Request reboot access** first if the page was reloaded). If setup fails, see [First start](first-start.md) for the journal and recovery commands, and `sudo nas-setup status`.

The wizard writes its storage plan to the root-owned `/var/lib/nas-first-start/first-start.json`. Until setup starts, it replaces only the storage part of an existing plan. For a preconfigured installation, set `nas.firstStart.configFile` to a reviewed root-owned file based on `setup/first-start.example.json` (see [First start](first-start.md)). The wizard still collects the passwords.

Setup rebuilds Authentik and PostgreSQL on the system partition, creates your permanent Authentik and data-pool-backed Linux administrator, and removes both temporary identities. The permanent administrator's home is `/tank/homes/<username>`.

## Step 4: Reboot and unlock

After the reboot the NAS is **locked** by design: only Authentik sign-in and the unlock page are served. The data pool is not imported or opened at boot; unlocking imports the ZFS pool (`zpool import -N`, never forced) or opens the Btrfs LUKS2 members before mounting the storage root.

1. **Unlock.** Browse to `https://nas.local/`, sign in as the administrator you created, and enter the KeePass database password on `/unlock/`, or run `sudo nas-secrets activate` at the console. See [Locked-state unlock](../locked-unlock.md).

2. **Sign in** at `https://nas.local/cockpit/` with the same administrator. Never use `akadmin` again.

3. **Copy the KeePassXC database off the NAS now.** `/var/lib/nas-control-plane/nas-secrets/NAS.kdbx` is on the system disk and holds the only copy of the storage key. If that disk fails and you have no copy, the encrypted pool cannot be read again. Select **Download a copy** on the **Operations** page of Cockpit and keep the file on another computer or a USB stick. `nas-doctor` and the overview warn while there is no copy, and after every change of a secret until you download it again. Also export the raw key as a second way in with `sudo nas-storage export-recovery-key /root/storage-recovery-key`; move that file off the NAS and delete it there. On encrypted Btrfs pools, also keep an off-host copy of `/var/lib/nas-storage/luks-headers/` (included in system backups).

4. **Get alerts on your phone**, so that you hear about a failed disk or backup. See [Get alerts on your phone](observability.md#get-alerts-on-your-phone).

5. **Record the other recovery material** offline, as listed in the [Recovery runbook](../reference/project-RECOVERY.md): host ID, `/dev/disk/by-id/...` paths, exact pool topology, the KeePassXC password, backup snapshot IDs, and Authentik recovery material. Update it after every storage or identity change.

`sudo nas-secrets status` reports the runtime token state. Setup already provisions the scoped Authentik API token and retires the bootstrap credentials, so no token step is required unless the status shows a warning; then follow the [Authentik token procedure](authentik.md#service-token).

## Step 5: Harden and mark the installation ready

`nas.installationReady = true` is the strict production gate. It is not needed to run the appliance, and enabling it before setup breaks setup: its boot-time input check requires the KeePass database file to exist before the protected services start. Enable it only when all of this is true, then rebuild with `sudo nas-rebuild switch`:

- `networking.hostId` is a unique value other than the placeholder, `nas.trustedInterfaces` is set, and a root filesystem and boot loader are declared.
- Backups are chosen deliberately: `nas.backup.enable = true`, with a repository outside the NAS added in Hangar after the setup, or `nas.zfsReplication.enable`. See [Backups](backups.md#set-up-the-backup).
- Recovery access exists: an administrator SSH key in Nix, or `nas.hostPolicy.consoleRecoveryVerified = true` after you tested console/KVM recovery.
- You know what the chosen [protection profile](protection.md) does not cover, above all the system disk.

Then see [Maintenance](maintenance.md#updates) before enabling automatic updates.

## Manual installation for advanced users

These steps replace steps 1 and 2 for another partition layout, a system disk that the installer refuses, or a start from a Git checkout. They need the official NixOS **26.11** minimal image for `x86_64-linux` from [nixos.org/download](https://nixos.org/download/), checked against the `.sha256` file next to it. Start the image in the firmware mode that you want to install. Afterwards go on with [step 3](#step-3-complete-guided-setup).

### Manual step 1: Boot the installer and prepare the source

1. Boot the NixOS installer USB, log in (the minimal image logs in as `nixos` without a password), and become root:

   ```console
   sudo -i
   ```

2. Confirm the network works (`ping -c1 nixos.org`). On a wired LAN it normally works through DHCP; for Wi-Fi follow the NixOS installer manual.

3. Enable flakes for this shell and clone the project at the release. Your own settings go into a separate directory, `/root/machine`, so the clone stays unchanged and `nas-update` can follow the project later:

   ```console
   export NIX_CONFIG="experimental-features = nix-command flakes"
   nix shell nixpkgs#git
   git clone --branch main https://github.com/TheDirepack/Nix-nas.git /root/nixos-nas
   git -C /root/nixos-nas reset --hard v<version>
   cp -r /root/nixos-nas/machine /root/machine
   ```

   The source archive of the release works as well, but `nas-update` cannot follow the project from it.

4. Note the name of the network interface that is plugged into your LAN and a stable identifier for each disk:

   ```console
   ip -br link
   ls -l /dev/disk/by-id/
   ```

   Use `/dev/disk/by-id/...` paths, never `/dev/sdX`, for anything destructive.

### Manual step 2: Partition the OS disk

Format **only the OS disk**. This step erases it. Confirm the `by-id` path resolves to the disk you intend (`lsblk`) before running anything. The data disks stay untouched; the wizard creates the pool on them later. This layout has no redundancy: when the OS disk fails, the NAS is down until you reinstall it and restore the [system backup](backups.md) and the copy of the KeePassXC database.

Replace `OS` with your disk's `by-id` path:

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

If you prefer [Disko](storage-recovery.md), the reviewed example is `installation/disko-os-disk-example.nix` (UEFI only). Replace the placeholder device, read what it will do, and run it from the installer, in `/root/nixos-nas`, with `nix --experimental-features "nix-command flakes" run github:nix-community/disko/latest -- --mode destroy,format,mount installation/disko-os-disk-example.nix`. This repository does not import Disko into the NixOS configuration, so the next step still generates the filesystem entries from the mounted disk. The pool-layout worksheet in `installation/pool-layout.md` helps you record the intended data layout.

With the OS disk mounted on `/mnt`, generate the hardware configuration, replacing the placeholder:

```console
nixos-generate-config --root /mnt --show-hardware-config > /root/machine/hardware-configuration.nix
```

Read the file. It must contain `fileSystems."/"` (and `fileSystems."/boot"` for UEFI) and no leftover placeholder text.

### Manual step 3: Edit `local.nix`

`/root/machine/local.nix` holds the settings of this machine. The shipped file already selects the `core-storage`, `identity-sharing` and `observability` profiles. Make these edits; leave `nas.installationReady = false` for now.

1. **Set `networking.hostId`.** The shipped value is the placeholder `00000000`. Derive a unique value of eight lowercase hex digits once:

   ```console
   head -c 8 /etc/machine-id
   ```

   The configuration refuses `00000000`, `8425e349` and `4b327644`, which are placeholders or examples that several computers could share.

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

4. **Declare a recovery administrator with an SSH key.** While the NAS is locked, the administrator you create in the wizard has its home on the (locked) data pool, so SSH key recovery needs an account whose home is on the system disk. The tested layout declares one in Nix. Choose a username **different from the one you will enter in the wizard**: setup refuses a wizard administrator whose home is not on the managed data pool. SSH accepts only members of `nas-administrators`, and `sudo` requires membership of `wheel` plus a password. Declare that password with `hashedPasswordFile`, never an inline `hashedPassword`: Nix store paths are world-readable, so an inline hash of a guessable recovery password can be copied out and cracked offline for `sudo`. Generate a strong, unique hash with `nix run nixpkgs#mkpasswd -- -m sha-512` and store it in the root-only file manual step 4 creates before installing:

   ```nix
   users.users.recovery = {
     isNormalUser = true;
     extraGroups = [ "wheel" "nas-administrators" "nas-operations" ];
     hashedPasswordFile = "/var/lib/nas/recovery-password-hash";
     openssh.authorizedKeys.keys = [ "ssh-ed25519 AAAA... you@example" ];
   };
   ```

5. **Optional name.** `networking.hostName` (default `nas`) decides the browser address `https://<hostName>.local/`. You choose the pool, its name and its encryption in the setup wizard. It is always mounted at `nas.storageRoot`, by default `/tank`.

Other options (`nas.autoUpdate`, backups, UPS, virtualization and so on) can wait until after setup; see [Administrator configuration](configuration.md).

### Manual step 4: Install NixOS

If the machine has less than 8 GiB of RAM, give the install build swap first. The QEMU-tested installer uses the same 8 GiB file, and the appliance needs no swap configuration afterwards:

```console
fallocate -l 8G /mnt/swapfile
chmod 0600 /mnt/swapfile
mkswap /mnt/swapfile
swapon /mnt/swapfile
```

Write the recovery user's password hash into the root-only file its `hashedPasswordFile` names ([manual step 3](#manual-step-3-edit-localnix)). `nixos-install` activates that file, and it persists as `/var/lib/nas/recovery-password-hash` on the installed system:

```console
install -d -m 0700 /mnt/var/lib/nas
nix run nixpkgs#mkpasswd -- -m sha-512 > /mnt/var/lib/nas/recovery-password-hash
chmod 0600 /mnt/var/lib/nas/recovery-password-hash
```

Then copy the project and your settings to their permanent locations on the new system and install from there. `nas.configurationDir` (default `/etc/nixos/nixos-nas`) and `nas.machineDir` (default `/etc/nixos/machine`) name them for `nas-update` and `nas-rebuild`:

```console
mkdir -p /mnt/etc/nixos
cp -a /root/nixos-nas /root/machine /mnt/etc/nixos/
nixos-install --root /mnt --flake /mnt/etc/nixos/nixos-nas#nas --override-input machine path:/mnt/etc/nixos/machine --no-root-passwd
bash /mnt/etc/nixos/nixos-nas/scripts/enroll-installation.sh /mnt
```

`#nas` means "the configuration named `nas` in the `flake.nix` of the project". `--override-input` replaces the placeholder settings of the project with yours; without it the installation stops, because no root filesystem is declared. The install builds a large closure and takes a long time. `--no-root-passwd` keeps the root account locked. Run enrollment once from the installer on the newly installed system disk. For an existing appliance, follow [Recover missing setup evidence](storage-recovery.md#recover-missing-setup-evidence) before attempting first start. Then reboot into the installed system and remove the USB stick:

```console
reboot
```

## Where to go next

- [Administrator configuration](configuration.md) — option behavior notes for encryption, Syncthing, backups, and more.
- [First start](first-start.md) — the complete setup-state reference, commands, and safeguards.
- [Storage installation and recovery](storage-recovery.md) — Disko examples and the rules to follow before formatting anything.
- [Locked-state unlock](../locked-unlock.md) — the everyday unlock transaction.
- [Configuration and management map](service-map.md) — which interface owns which setting.
- [Generated command help](../reference/commands.md) — every NAS command and option.
- [Recovery runbook](../reference/project-RECOVERY.md) — what to do when something breaks.

## If something goes wrong

Protected services stay stopped until secrets and storage checks succeed; this is intentional. While locked, a `nas_admin` member can sign in and unlock at `/unlock/`. If that page is unavailable or activation fails, recover from the local console, SSH with a provisioned recovery key, or hardware KVM using `sudo nas-secrets activate`, then follow the [Recovery runbook](../reference/project-RECOVERY.md) if the failure persists.
