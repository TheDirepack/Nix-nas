{ config, lib, pkgs, nasInternal, ... }:

let
  inherit (nasInternal)
    cfg
    recordBackupRun
    sanoidPolicy
    snapshotDatasets
  ;
  smartAlert = pkgs.writeShellScript "nas-smart-alert" ''
    exec ${nasInternal.nasAlert}/bin/nas-alert "$SMARTD_SUBJECT" "$SMARTD_FULLMESSAGE"
  '';

  syncoidArgs =
    # A raw stream stays encrypted on the target. For an unencrypted dataset it
    # only keeps the blocks compressed.
    [ "--sendoptions=w" ]
    ++ lib.optional cfg.zfsReplication.recursive "--recursive"
    ++ lib.optional cfg.zfsReplication.useExistingSnapshots "--no-sync-snap"
    ++ cfg.zfsReplication.extraArgs
    ++ [ cfg.zfsDataset cfg.zfsReplication.target ];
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

    services.sanoid = {
      enable = true;
      interval = "hourly";
      templates.production = sanoidPolicy;
      datasets = lib.genAttrs snapshotDatasets (dataset: {
        use_template = [ "production" ];
        # The managed dataset has its own snapshots.
        recursive = if lib.hasPrefix "${dataset}/" cfg.zfsDataset then false else "zfs";
      });
    };

    services.zfs = {
      autoScrub = {
        enable = true;
        interval = "Sun *-*-1..7 03:00";
        randomizedDelaySec = "2h";
      };
      trim = {
        enable = cfg.zfsTrimEnable;
        interval = "Wed 03:00";
        randomizedDelaySec = "2h";
      };
      zed.enableMail = false;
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

    # The instance is the name of the disk in /dev/disk/by-id. The program erases
    # the disk, so only nas-cockpit-api starts it, after a confirmation.
    systemd.services."nas-disk-test@" = {
      description = "Erase and test the disk %i";
      restartIfChanged = false;
      onFailure = nasInternal.failureAlert;
      path = [ config.boot.zfs.package pkgs.e2fsprogs pkgs.smartmontools pkgs.util-linux ];
      serviceConfig = {
        Type = "exec";
        ExecStart = "${nasInternal.nasControl}/bin/nas-disk-test %i";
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

    systemd.services.nas-syncoid = lib.mkIf cfg.zfsReplication.enable {
      description = "Replicate the NAS ZFS dataset with Syncoid";
      restartIfChanged = false;
      onFailure = nasInternal.failureAlert;
      requires = [ "nas-zfs-mount-guard.service" ];
      after = [ "nas-zfs-mount-guard.service" "network-online.target" ];
      wants = [ "network-online.target" ];
      # A running copy holds the dataset, which would keep the NAS from locking.
      partOf = [ "nas-protected-services.target" ];
      unitConfig = {
        RequiresMountsFor = lib.optional (!cfg.zfsEncryption.enable) cfg.zfsRoot;
        AssertPathIsMountPoint = cfg.zfsRoot;
      };
      serviceConfig = {
        Type = "oneshot";
        ExecStartPre = [ (recordBackupRun "start" "replication") ];
        ExecStart = "${pkgs.sanoid}/bin/syncoid ${lib.escapeShellArgs syncoidArgs}";
        ExecStopPost = [ (recordBackupRun "record" "replication") ];
        Nice = 10;
        IOSchedulingClass = "best-effort";
        IOSchedulingPriority = 7;
      };
    };
  };
}
