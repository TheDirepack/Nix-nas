{ ... }:

# Complete docs/src/admin/installation.md before enabling installationReady.
{
  imports = [
    ./modules/profiles/core-storage.nix
    ./modules/profiles/identity-sharing.nix
    ./modules/profiles/observability.nix
  ];

  # Begin of the settings of this machine. The installer image replaces them.
  networking.hostId = "00000000";
  nas.trustedInterfaces = [ ];
  boot.loader.systemd-boot.enable = false;
  boot.loader.efi.canTouchEfiVariables = false;
  # End of the settings of this machine.

  system.stateVersion = "26.05";
  boot.loader.systemd-boot.configurationLimit = 20;

  nas = {
    installationReady = false;

    configurationDir = "/etc/nixos/nixos-nas";

    networking.firewall.zone = "nas-lan";

    observability.retentionTime = "30d";

    desktop.enable = false;

    hardware = {
      cpuVendor = "auto";
      gpuVendors = [ ];
      graphicsEnable = true;

      nvidia = {
        openKernelModule = false;
        containerToolkit = false;
      };
    };

    zfsRoot = "/tank";
    zfsPool = "tank";
    zfsDataset = "tank/nas";
    zfsImportAtBoot = false;
    zfsTrimEnable = false;

    zfsEncryption = {
      enable = true;
      algorithm = "aes-256-gcm";
    };

    identity = {
      authentikPath = "/identity/";
      bootstrapEmail = "admin@nas.local";
      syncInterval = "5min";
    };

    syncthing.internetDiscovery = false;
    vaultwarden.ssoOnly = true;

    tftp = {
      enable = false;
      writable = false;
      port = 69;
      internalPort = 3969;
      responsePortStart = 40000;
      responsePortEnd = 40099;
    };

    power = {
      cpuGovernor = null;
      ups = {
        enable = false;
        mode = "standalone";
        name = "nas-ups";
        description = "NAS UPS";
        driver = "usbhid-ups";
        port = "auto";
        directives = [ ];
        passwordFile = "/etc/nixos/nixos-nas/secrets/nut-monitor-password";
        monitorUser = "nasmon";
        monitorSystem = "";
        serverListenAddresses = [ "127.0.0.1" "::1" ];
        web = {
          enable = true;
          allowControl = false;
          upsdAddress = "127.0.0.1";
          upsdPort = 3493;
        };
      };
    };

    virtualization = {
      enable = false;
      storagePath = "";
      runAsRoot = false;
      swtpm = true;
      virtiofs = true;
      allowedBridges = [ ];
    };

    secrets = {
      keepassDatabase = "/var/lib/nas-control-plane/nas-secrets/NAS.kdbx";
      keepassKeyFile = null;
      keepassGroup = "NixOS NAS";
    };

    alerting.enable = false;

    backup = {
      enable = false;
      # Root-owned 0600 files on the system disk. /run is empty after a boot.
      repositoryFile = "/var/lib/nas-backup/restic-repository";
      passwordFile = "/var/lib/nas-backup/restic-password";
      allowSamePoolRepository = false;
      stagingPath = "/var/lib/nas-backup/staging";
      restoreVerification = {
        enable = true;
        onCalendar = "monthly";
        targetPath = "/var/lib/nas-backup/restore-verify";
      };
    };

    autoUpdate = {
      enable = false;
      onCalendar = "Mon 03:00";
      apply = false;
    };
  };
}
