{ config, lib, pkgs, nasInternal, ... }:

let
  inherit (nasInternal)
    cfg
    recordBackupRun
  ;
  smartAlert = pkgs.writeShellScript "nas-smart-alert" ''
    exec ${nasInternal.nasAlert}/bin/nas-alert "$SMARTD_SUBJECT" "$SMARTD_FULLMESSAGE"
  '';
  # The notification scripts of ZFS hand their text to a mail program. ZED ends
  # a script after ten seconds, so the alert runs in a unit of its own.
  zfsAlert = pkgs.writeShellScript "nas-zfs-alert" ''
    exec ${pkgs.systemd}/bin/systemd-run --quiet --collect --no-block \
      ${nasInternal.nasAlert}/bin/nas-alert "$1" "$(${pkgs.coreutils}/bin/head -c 3000)"
  '';
in
{
  config = {
    services.avahi = lib.mkIf (cfg.trustedInterfaces != [ ]) {
      enable = true;
      nssmdns4 = true;
      openFirewall = false;
      wideArea = false;
      settings = {
        server.allow-interfaces = cfg.trustedInterfaces;
        publish = {
          disable-publishing = false;
          publish-addresses = true;
          publish-workstation = true;
        };
      };
      extraServiceFiles.nas-services = ''
        <?xml version="1.0" standalone='no'?>
        <!DOCTYPE service-group SYSTEM "avahi-service.dtd">
        <service-group>
          <name replace-wildcards="yes">%h NAS</name>
          <service>
            <type>_https._tcp</type>
            <port>443</port>
            <txt-record>path=/</txt-record>
          </service>
          <service>
            <type>_webdavs._tcp</type>
            <port>443</port>
            <txt-record>path=/shares/dav/</txt-record>
          </service>
          ${lib.optionalString cfg.tftp.enable ''
          <service>
            <type>_tftp._udp</type>
            <port>${toString cfg.tftp.port}</port>
            <txt-record>path=/tftp/</txt-record>
          </service>
          ''}
        </service-group>
      '';
    };

    services.zfs = {
      trim = {
        enable = cfg.zfsTrimEnable;
        interval = "Wed 03:00";
        randomizedDelaySec = "2h";
      };
      zed = {
        enableMail = false;
        settings = lib.mkIf cfg.alerting.enable {
          ZED_EMAIL_ADDR = [ "root" ];
          ZED_EMAIL_PROG = "${zfsAlert}";
          ZED_EMAIL_OPTS = "'@SUBJECT@'";
          # The limit applies to each kind of event of each disk.
          ZED_NOTIFY_INTERVAL_SECS = 3600;
        };
      };
    };

    services.smartd = {
      enable = lib.mkDefault cfg.alerting.enable;
      # A virtual machine has no disk with SMART data.
      extraOptions = [ "-q never" ];
      notifications.mail.enable = false;
      notifications.wall.enable = false;
      # A short self-test each night and a long one on the first of the month. A
      # sleeping disk makes up for them when it runs, at the latest after a week.
      defaults.monitored = "${lib.optionalString cfg.power.spinDown.enable "-n standby,336,q "}-a -s (S/../.././02|L/../01/./04) -m <nomailer> -M exec ${smartAlert}";
    };

    # Only smartd reports a failing disk, so its own end must not be silent.
    systemd.services.smartd = lib.mkIf config.services.smartd.enable {
      onFailure = nasInternal.failureAlert;
    };

    # The instance is the name of the disk in /dev/disk/by-id. The program erases
    # the disk, so only nas-cockpit-api starts it, after a confirmation.
    systemd.services."nas-disk-test@" = {
      description = "Erase and test the disk %i";
      restartIfChanged = false;
      onFailure = nasInternal.failureAlert;
      path = [ config.boot.zfs.package pkgs.btrfs-progs pkgs.cryptsetup pkgs.e2fsprogs pkgs.smartmontools pkgs.util-linux ];
      environment = nasInternal.storageDefaults;
      serviceConfig = {
        Type = "exec";
        EnvironmentFile = "-${nasInternal.storageChoiceFile}";
        ExecStart = "${nasInternal.nasPrograms}/bin/nas-disk-test %i";
        # The program ends badblocks itself and records that it was stopped.
        KillMode = "mixed";
        Nice = 10;
        IOSchedulingClass = "idle";
        StateDirectory = "nas-disk-test";
        StateDirectoryMode = "0700";
        CapabilityBoundingSet = [ "CAP_SYS_ADMIN" "CAP_SYS_RAWIO" ];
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
    };

    systemd.services.nas-storage-scrub = {
      description = "Start the scheduled scrub of the NAS storage pool";
      restartIfChanged = false;
      onFailure = nasInternal.failureAlert;
      requisite = [ "nas-protected-services.target" ];
      after = [ "nas-storage-mount-guard.service" "nas-protected-services.target" ];
      partOf = [ "nas-protected-services.target" ];
      unitConfig.AssertPathIsMountPoint = cfg.storageRoot;
      environment = nasInternal.storageDefaults;
      serviceConfig = {
        Type = "oneshot";
        EnvironmentFile = "-${nasInternal.storageChoiceFile}";
        ExecStart = "${nasInternal.nasStorage}/bin/nas-storage scrub";
        Nice = 10;
        IOSchedulingClass = "idle";
      };
    };

    systemd.services.nas-storage-replication = lib.mkIf cfg.zfsReplication.enable {
      description = "Replicate the storage volume of the NAS";
      restartIfChanged = false;
      onFailure = nasInternal.failureAlert;
      requires = [ "nas-storage-mount-guard.service" ];
      after = [ "nas-storage-mount-guard.service" "network-online.target" ];
      wants = [ "network-online.target" ];
      # A running copy holds the dataset, which would keep the NAS from locking.
      partOf = [ "nas-protected-services.target" ];
      unitConfig.AssertPathIsMountPoint = cfg.storageRoot;
      # The names of the snapshots on Btrfs hold the time.
      environment.TZ = "UTC";
      serviceConfig = {
        Type = "oneshot";
        ExecStartPre = [ (recordBackupRun "start" "replication") ];
        ExecStart = "${nasInternal.nasStorage}/bin/nas-storage replicate ${lib.escapeShellArg cfg.zfsReplication.target}";
        ExecStopPost = [ (recordBackupRun "record" "replication") ];
        Nice = 10;
        IOSchedulingClass = "best-effort";
        IOSchedulingPriority = 7;
      };
    };
  };
}
