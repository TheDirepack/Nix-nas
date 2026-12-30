{ config, lib, pkgs, nasInternal, ... }:

let
  inherit (nasInternal) cfg cloudSyncUnit nasPrograms storageChoiceFile storageDefaults;
  inherit (cfg.power) spinDown night;
  # Work that takes long and holds no lock.
  longWork = [
    "nas-disk-test@*.service"
    "nas-update-*.service"
    "nas-auto-update.service"
    "nas-storage-replication.service"
    "nas-backup-restore-verify.service"
    "nas-application-updates.service"
    "${cloudSyncUnit "*"}.service"
  ];
  sandbox = {
    CapabilityBoundingSet = [ "" ];
    LockPersonality = true;
    MemoryDenyWriteExecute = true;
    NoNewPrivileges = true;
    PrivateNetwork = true;
    PrivateTmp = true;
    ProtectControlGroups = true;
    ProtectHome = true;
    ProtectKernelModules = true;
    ProtectKernelTunables = true;
    ProtectSystem = "strict";
    RestrictAddressFamilies = [ "AF_UNIX" ];
    RestrictNamespaces = true;
    RestrictSUIDSGID = true;
  };
in
{
  config = lib.mkMerge [
    (lib.mkIf spinDown.enable {
      systemd.services.nas-disk-sleep = {
        description = "Let idle hard disks sleep";
        wantedBy = [ "multi-user.target" ];
        onFailure = nasInternal.failureAlert;
        path = [ pkgs.smartmontools ];
        serviceConfig = sandbox // {
          ExecStart = "${nasPrograms}/bin/nas-power disks --after ${toString spinDown.afterMinutes}m";
          Restart = "on-failure";
          RestartSec = "1min";
          RuntimeDirectory = "nas-power";
          # smartctl sends commands to the disk.
          CapabilityBoundingSet = [ "CAP_SYS_RAWIO" ];
          DevicePolicy = "closed";
          DeviceAllow = [ "block-sd rw" ];
        };
      };
    })

    (lib.mkIf cfg.power.saving {
      boot.kernelParams = [ "pcie_aspm.policy=powersave" ];
      # The disks can still wake the link, unlike with min_power.
      powerManagement.scsiLinkPolicy = "med_power_with_dipm";
    })

    (lib.mkIf cfg.power.wakeOnLan {
      # A link file of our own would replace the rules that name the interfaces.
      environment.etc."systemd/network/99-default.link.d/50-nas-wake-on-lan.conf".text = ''
        [Link]
        WakeOnLan=magic
      '';
    })

    (lib.mkIf night.enable {
      assertions = [{
        assertion = night.off != night.on;
        message = "nas.power.night.off and nas.power.night.on must be different times.";
      }];
      systemd.services.nas-power-off = {
        description = "Turn the NAS off for the night";
        restartIfChanged = false;
        onFailure = nasInternal.failureAlert;
        path = [ config.boot.zfs.package pkgs.btrfs-progs pkgs.cryptsetup pkgs.util-linux config.systemd.package ];
        environment = storageDefaults;
        serviceConfig = {
          Type = "exec";
          EnvironmentFile = "-${storageChoiceFile}";
          ExecStart = "${nasPrograms}/bin/nas-power off --until ${night.on} ${lib.escapeShellArgs (map (lib.replaceStrings [ "%" ] [ "%%" ]) longWork)}";
        };
      };
      # Not persistent: a NAS that was off at that time must not turn off at once.
      systemd.timers.nas-power-off = {
        wantedBy = [ "timers.target" ];
        timerConfig = { OnCalendar = "*-*-* ${night.off}:00"; AccuracySec = "1min"; };
      };
    })
  ];
}
