{ config, lib, pkgs, nasInternal, ... }:

let
  inherit (nasInternal)
    bootstrapAuthentikDataDir
    cfg
    copypartyDataDir
    copypartyUserConfigDir
    failureAlert
    nasBackupStatus
    sanoidPolicy
    syncthingConfigDir
    vaultwardenBackupDir
    vaultwardenDataDir
  ;
  backupStage = cfg.backup.stagingPath;
  authentikArtifact = "${backupStage}/authentik-database";
  copypartyArtifact = "${backupStage}/copyparty-databases";
  vaultwardenArtifact = "${backupStage}/vaultwarden-data";
  # Consistent copies of the appliance's own databases, made before each run.
  databaseDumps = [
    { unit = "nas-backup-authentik-dump.service"; artifact = authentikArtifact; }
    { unit = "nas-backup-copyparty-dump.service"; artifact = copypartyArtifact; }
  ] ++ lib.optional cfg.vaultwarden.enable
    {
      unit = "backup-vaultwarden.service";
      artifact = vaultwardenArtifact;
      database = "${vaultwardenDataDir}/db.sqlite3";
    };
  v2BackupInventory = "/run/nas-control/backup-resources.json";
  v2BackupRuntimePaths = "/run/nas-control/restic-v2-runtime-paths";
  # Names the ZFS snapshots that a run made, so it must survive a power cut.
  v2BackupRuntimeState = "/var/lib/nas-backup/runtime-state.json";
  backupPolicy = import ../internal/backup-policy.nix { inherit lib; } cfg;
  localResticRepository = backupPolicy.localRepository;
  inherit (backupPolicy) usesLocalRepository;
  # Any repository file may name an rclone: repository, which Restic resolves
  # through rclone on PATH.
  rcloneRequired = !usesLocalRepository;
  rcloneEnvironment = lib.optionalAttrs (cfg.backup.rcloneConfigFile != "") {
    RCLONE_CONFIG = cfg.backup.rcloneConfigFile;
  };
  resticRepository =
    if usesLocalRepository
    then { repository = localResticRepository; }
    else { repositoryFile = cfg.backup.repositoryFile; };
  resticRepositoryArgs =
    if usesLocalRepository
    then [ "--repo" localResticRepository ]
    else [ "--repository-file" cfg.backup.repositoryFile ];
  resticCommand = "${pkgs.restic}/bin/restic ${lib.escapeShellArgs resticRepositoryArgs}";
  restoreVerifyPath = cfg.backup.restoreVerification.targetPath;
  authentikDump = pkgs.writeShellScript "nas-backup-authentik-dump" ''
    set -euo pipefail
    artifact=${lib.escapeShellArg authentikArtifact}
    install -d -m 0700 "$artifact"
    temporary="$artifact/.database.pgdump.$$"
    trap 'rm -f "$temporary"' EXIT
    ${pkgs.util-linux}/bin/runuser -u postgres -- \
      ${config.services.postgresql.package}/bin/pg_dump --format=custom authentik \
      > "$temporary"
    chmod 0600 "$temporary"
    mv -f "$temporary" "$artifact/database.pgdump"
    trap - EXIT
  '';

  copypartyDump = pkgs.writeShellScript "nas-backup-copyparty-dump" ''
    set -euo pipefail
    source_root=${lib.escapeShellArg "${copypartyDataDir}/copyparty"}
    artifact=${lib.escapeShellArg copypartyArtifact}
    install -d -m 0700 "$artifact"
    ${pkgs.findutils}/bin/find "$artifact" -mindepth 1 -maxdepth 1 -exec rm -rf -- {} +
    umask 077
    cd -- "$artifact"
    for name in shares.db sessions.db; do
      source="$source_root/$name"
      if [ -f "$source" ]; then
        ${pkgs.sqlite}/bin/sqlite3 -batch -bail -readonly -nofollow -init /dev/null \
          -- "$source" ".backup $name"
        chmod 0600 "$name"
      fi
    done
    printf '%s\n' 'CopyParty database dump' > .complete
  '';

  v2BackupCleanup = lib.escapeShellArgs [
    "${nasInternal.nasV2}/bin/nas-v2"
    "backup-cleanup"
    "--paths"
    v2BackupRuntimePaths
    "--state"
    v2BackupRuntimeState
    "--staging-root"
    backupStage
    "--zfs"
    "${pkgs.zfs}/bin/zfs"
    "--systemctl"
    "${pkgs.systemd}/bin/systemctl"
  ];

  recoveryPaths = [
    "/boot"
    "/etc/machine-id"
    "/etc/ssh"
    "/var/lib/nixos"
    cfg.configurationDir
    cfg.secrets.keepassDatabase
    "/var/lib/caddy"
    "/var/lib/authentik"
    copypartyUserConfigDir
    "${cfg.zfsRoot}/nas-control"
    "/var/lib/nas-identity-sync"
    "/var/lib/nas-setup"
    # The recovery login of the documented installation.
    "/var/lib/nas/recovery-password-hash"
  ]
  ++ lib.optionals cfg.networking.enable [
    "/etc/NetworkManager/system-connections"
  ]
  ++ lib.optionals (cfg.networking.enable && cfg.networking.firewall.enable) [
    "/var/lib/nas-firewall"
  ]
  ++ lib.optionals (cfg.observability.enable && cfg.observability.grafana.enable) [
    "/var/lib/grafana"
  ]
  ++ lib.optionals cfg.observability.ntfy.enable [
    "/var/lib/ntfy-sh"
  ]
  ++ lib.optional cfg.syncthing.enable syncthingConfigDir
  ++ map (dump: dump.artifact) databaseDumps;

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
      datasets.${cfg.zfsDataset} = {
        use_template = [ "production" ];
        recursive = "zfs";
      };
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

    services.smartd.enable = lib.mkDefault false;

    environment.etc."nas-control/backup-policy.json".text = builtins.toJSON backupPolicy.runtime;
    environment.systemPackages = [ nasBackupStatus ];

     services.restic.backups = lib.mkIf cfg.backup.enable {
      nas-boot-system = ({
        initialize = true;
        inhibitsSleep = true;
        dynamicFilesFrom = ''
          #!${pkgs.runtimeShell}
          # Restic stores a link as a link, so add its target. It also reports a
          # failed backup when one path is missing.
          for path in ${lib.escapeShellArgs recoveryPaths}; do
            if [[ ! -e "$path" ]]; then
              echo "Nothing to back up at $path" >&2
              continue
            fi
            printf '%s\n' "$path"
            [[ ! -L "$path" ]] || ${pkgs.coreutils}/bin/realpath -e -- "$path"
          done
          ${pkgs.coreutils}/bin/cat ${lib.escapeShellArg v2BackupRuntimePaths}
        '';
        passwordFile = cfg.backup.passwordFile;
        backupPrepareCommand = ''
          #!${pkgs.runtimeShell}
          set -euo pipefail
          for secret in ${lib.escapeShellArgs ([ cfg.backup.passwordFile ] ++ lib.optional (!usesLocalRepository) cfg.backup.repositoryFile)}; do
            [[ -s "$secret" ]] || { echo "The backup cannot run: $secret is missing or empty" >&2; exit 1; }
          done
          # A power cut leaves the snapshots of the interrupted run.
          ${v2BackupCleanup}
          backup_stage=${lib.escapeShellArg backupStage}
          test ! -L "$backup_stage"
          install -d -m 0700 "$backup_stage"
          available=$(${pkgs.coreutils}/bin/df --output=avail -B1 "$backup_stage" | ${pkgs.coreutils}/bin/tail -n 1 | ${pkgs.coreutils}/bin/tr -d "[:space:]")
          [[ "$available" =~ ^[0-9]+$ && "$available" -ge ${toString cfg.backup.stagingMinFreeBytes} ]] || { echo "Insufficient free space in $backup_stage" >&2; exit 1; }
          ${lib.optionalString usesLocalRepository ''
          install -d -m 0700 ${lib.escapeShellArg localResticRepository}
          ''}

          ${lib.concatMapStringsSep "\n" (dump: ''
          rm -rf ${lib.escapeShellArg dump.artifact}
          install -d -m 0700 ${lib.escapeShellArg dump.artifact}
          ${if dump ? database then ''
          if [[ -e ${lib.escapeShellArg dump.database} ]]; then
            ${pkgs.systemd}/bin/systemctl start ${dump.unit}
          else
            echo "The application was never used" > ${lib.escapeShellArg "${dump.artifact}/.empty"}
          fi
          '' else "${pkgs.systemd}/bin/systemctl start ${dump.unit}"}
          '') databaseDumps}

          # Take the snapshots and run the dump jobs that applications declare in
          # the V2 desired state, and list the paths for Restic.
          ${nasInternal.nasV2}/bin/nas-v2 backup-prepare \
            --inventory ${lib.escapeShellArg v2BackupInventory} \
            --paths ${lib.escapeShellArg v2BackupRuntimePaths} \
            --state ${lib.escapeShellArg v2BackupRuntimeState} \
            --staging-root ${lib.escapeShellArg backupStage} \
            --zfs ${pkgs.zfs}/bin/zfs \
            --systemctl ${pkgs.systemd}/bin/systemctl
        '';
        backupCleanupCommand = ''
          #!${pkgs.runtimeShell}
          set -euo pipefail
          ${v2BackupCleanup}
          rm -rf ${lib.escapeShellArg backupStage}
        '';
        # schedules.nix has the timer; it runs only while the NAS is unlocked.
        timerConfig = null;
      } // resticRepository);
    };

    systemd.services.restic-backups-nas-boot-system = lib.mkIf cfg.backup.enable {
      onFailure = failureAlert;
      # Not the reconciler: an application that cannot start must not stop the
      # backup of the others.
      requires = lib.optional usesLocalRepository "nas-zfs-mount-guard.service";
      after = [ "nas-managed-services-reconcile.service" ]
        ++ lib.optional usesLocalRepository "nas-zfs-mount-guard.service";
      unitConfig = {
        RequiresMountsFor = [ backupStage ] ++ lib.optional usesLocalRepository cfg.zfsRoot;
        ConditionPathExists = v2BackupInventory;
      };
      path = lib.mkIf rcloneRequired [ pkgs.rclone ];
      environment = rcloneEnvironment;
      # Durable attempt/result for nas-backup-status; a recording failure must
      # not change the backup result.
      serviceConfig.ExecStartPre = [ "-${nasBackupStatus}/bin/nas-backup-status start backup" ];
      serviceConfig.ExecStopPost = [ "-${nasBackupStatus}/bin/nas-backup-status record backup" ];
    };

    systemd.services.nas-backup-authentik-dump = {
      description = "Create a consistent copy of the Authentik database";
      onFailure = failureAlert;
      requires = [ "postgresql.service" ];
      after = [ "postgresql.service" ];
      serviceConfig = {
        Type = "oneshot";
        ExecStart = authentikDump;
        UMask = "0077";
      };
    };

    systemd.services.nas-backup-copyparty-dump = {
      description = "Create consistent copies of the CopyParty databases";
      onFailure = failureAlert;
      serviceConfig = {
        Type = "oneshot";
        ExecStart = copypartyDump;
        UMask = "0077";
      };
    };

    # Runs as part of the backup instead of on the schedule of nixpkgs.
    systemd.services.backup-vaultwarden = lib.mkIf cfg.vaultwarden.enable {
      wantedBy = lib.mkOverride 90 [ ];
      requires = [ "nas-zfs-mount-guard.service" ];
      after = [ "nas-zfs-mount-guard.service" ];
      unitConfig.RequiresMountsFor = [ cfg.zfsRoot vaultwardenDataDir ];
      serviceConfig = {
        # Expose only this job's artifact to the unprivileged upstream worker.
        BindPaths = [ (lib.escapeShellArg "${vaultwardenArtifact}:${vaultwardenBackupDir}") ];
        ExecStartPre = "+${pkgs.coreutils}/bin/chown --no-dereference vaultwarden:vaultwarden ${lib.escapeShellArg vaultwardenArtifact}";
        ExecStartPost = "${pkgs.coreutils}/bin/test -s ${vaultwardenBackupDir}/db.sqlite3";
        UMask = "0077";
      };
    };
    systemd.timers.backup-vaultwarden = lib.mkIf cfg.vaultwarden.enable {
      wantedBy = lib.mkOverride 90 [ ];
    };

    systemd.services.nas-backup-restore-verify = lib.mkIf (
      cfg.backup.enable && cfg.backup.restoreVerification.enable
    ) {
      description = "Restore and validate the latest NAS recovery backup in isolation";
      onFailure = nasInternal.failureAlert;
      after = [ "network-online.target" ];
      wants = [ "network-online.target" ];
      unitConfig.RequiresMountsFor = [ restoreVerifyPath ]
        ++ lib.optional usesLocalRepository localResticRepository;
      serviceConfig = {
        Type = "oneshot";
        Nice = 15;
        IOSchedulingClass = "idle";
        TimeoutStartSec = "6h";
        UMask = "0077";
        ExecStartPre = [ "-${nasBackupStatus}/bin/nas-backup-status start restore-verify" ];
        ExecStopPost = [ "-${nasBackupStatus}/bin/nas-backup-status record restore-verify" ];
      };
      path = [ pkgs.coreutils ] ++ lib.optional rcloneRequired pkgs.rclone;
      environment = rcloneEnvironment;
      script = ''
        set -euo pipefail
        verify_root=${lib.escapeShellArg restoreVerifyPath}
        restore_root="$verify_root/restored"
        cleanup() {
          rm -rf "$verify_root"
        }
        trap cleanup EXIT
        rm -rf "$verify_root"
        install -d -m 0711 "$verify_root"
        install -d -m 0700 "$restore_root"
        available=$(${pkgs.coreutils}/bin/df --output=avail -B1 "$verify_root" | ${pkgs.coreutils}/bin/tail -n 1 | ${pkgs.coreutils}/bin/tr -d "[:space:]")
        export RESTIC_PASSWORD_FILE=${lib.escapeShellArg cfg.backup.passwordFile}
        # The repository can hold other hosts, and the restore must not fill the
        # disk that also carries PostgreSQL and the KeePass database.
        host=${lib.escapeShellArg config.networking.hostName}
        needed=$(${resticCommand} stats latest --host "$host" --mode restore-size --json | ${pkgs.jq}/bin/jq -er .total_size)
        [[ "$available" =~ ^[0-9]+$ && "$needed" =~ ^[0-9]+$ ]] \
          && (( available >= needed + ${toString cfg.backup.stagingMinFreeBytes} )) \
          || { echo "Insufficient free space in $verify_root: $available bytes are free, the backup needs $needed" >&2; exit 1; }
        ${resticCommand} restore latest --host "$host" --target "$restore_root"
        [[ -d "$restore_root"${lib.escapeShellArg bootstrapAuthentikDataDir} ]]

        # Check the restored database copies and every resource that applications
        # declare; ordinary files are only checked for their presence.
        ${nasInternal.nasV2}/bin/nas-v2 backup-verify \
          --inventory ${lib.escapeShellArg v2BackupInventory} \
          --restore-root "$restore_root" \
          ${lib.concatMapStringsSep " " (dump: "--dump ${lib.escapeShellArg dump.artifact}") databaseDumps} \
          --sqlite ${pkgs.sqlite}/bin/sqlite3 \
          --pg-restore ${config.services.postgresql.package}/bin/pg_restore

        # These are host recovery substrate rather than application resources.
        # Check against the restored dataset path (cfg.zfsRoot/nas-control), not
        # the live-system compatibility symlink /var/lib/nas-control, which the
        # raw restic restore does not recreate.
        [[ -d "$restore_root"${lib.escapeShellArg "${cfg.zfsRoot}/nas-control"} ]]
      '';
    };

    systemd.services.nas-syncoid = lib.mkIf cfg.zfsReplication.enable {
      description = "Replicate the NAS ZFS dataset with Syncoid";
      onFailure = nasInternal.failureAlert;
      requires = [ "nas-zfs-mount-guard.service" ];
      after = [ "nas-zfs-mount-guard.service" "network-online.target" ];
      wants = [ "network-online.target" ];
      unitConfig = {
        RequiresMountsFor = lib.optional (!cfg.zfsEncryption.enable) cfg.zfsRoot;
        AssertPathIsMountPoint = cfg.zfsRoot;
      };
      serviceConfig = {
        Type = "oneshot";
        ExecStartPre = [ "-${nasBackupStatus}/bin/nas-backup-status start replication" ];
        ExecStart = "${pkgs.sanoid}/bin/syncoid ${lib.escapeShellArgs syncoidArgs}";
        ExecStopPost = [ "-${nasBackupStatus}/bin/nas-backup-status record replication" ];
        Nice = 10;
        IOSchedulingClass = "best-effort";
        IOSchedulingPriority = 7;
      };
    };
  };
}
