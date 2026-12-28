{ config, lib, pkgs, nasInternal, ... }:

# Copies folders of the share tree to a cloud and back. The rules are in
# go/internal/cloudsyncrule; schedules.nix has the timers.
let
  inherit (nasInternal) cfg cloudSyncUnit failureAlert nasControl secretRoot shareRoot storageChoiceFile storageDefaults;
  inherit (cfg.cloudSync) tasks;
  command = "${nasControl}/bin/nas-cloud-sync";
  recordDirectory = "/var/lib/nas-cloud-sync";

  # The full privileges are for the result, which the task itself must not
  # write. A failure to record must not change the result of the run.
  record = verb: name: "-+${pkgs.writeShellScript "nas-cloud-sync-${verb}-${name}" ''
    ${command} ${verb} ${name} && exit 0
    ${lib.optionalString cfg.alerting.enable ''
      ${nasInternal.nasAlert}/bin/nas-alert \
        ${lib.escapeShellArg "The result of the cloud sync task ${name} is not recorded"} \
        ${lib.escapeShellArg "The state of ${cloudSyncUnit name} on ${config.networking.hostName} is unknown until the next recorded run. Check the free space and the permissions of ${recordDirectory}, then read the journal of the unit."}
    ''}
    exit 1
  ''}";

  # A task that only reads the shares does not share its user with CopyParty,
  # which could otherwise read the credentials of the running task.
  readOnlyUser = "nas-cloud-sync";

  mkService = name: task:
    let writes = task.direction == "pull";
    in {
      description = "Cloud sync task ${name}";
      onFailure = failureAlert;
      restartIfChanged = false;
      partOf = [ "nas-protected-services.target" ];
      wants = [ "network-online.target" ];
      requires = [ "nas-storage-mount-guard.service" ];
      after = [ "network-online.target" "nas-storage-mount-guard.service" ];
      unitConfig.AssertPathExists = "${secretRoot}/ready";
      path = [ pkgs.rclone ];
      environment = {
        SSL_CERT_FILE = config.security.pki.caBundle;
        inherit (storageDefaults) NAS_STORAGE_VOLUME;
      };
      serviceConfig = {
        Type = "oneshot";
        EnvironmentFile = "-${storageChoiceFile}";
        ExecStartPre = [ (record "start" name) ];
        ExecStart = "${command} run ${name}";
        ExecStopPost = [ (record "record" name) ];
        # A stop, for example by the lock, is not a failure of the task.
        SuccessExitStatus = 20;
        # The command stops rclone itself and then reports the stop.
        KillMode = "mixed";
        TimeoutStopSec = 45;

        User = if writes then "copyparty" else readOnlyUser;
        Group = "copyparty";
        # The same modes as files that CopyParty stores.
        UMask = "0007";
        LoadCredential = "rclone-config:${secretRoot}/cloud-sync/rclone-config";
        # Used when the vault has no configuration, so that the task can say so.
        SetCredential = "rclone-config:missing";
        RuntimeDirectory = cloudSyncUnit name;
        RuntimeDirectoryMode = "0700";

        # Of the pool, only the share tree exists here, and only the folder of a
        # pull can be written.
        ProtectSystem = "strict";
        TemporaryFileSystem = "${cfg.storageRoot}:ro";
        BindReadOnlyPaths = [ shareRoot ];
        ReadWritePaths = lib.optional writes "\"-${lib.replaceStrings [ "%" ] [ "%%" ] "${shareRoot}/${task.folder}"}\"";
        # TemporaryFileSystem would also hide /var from the recording commands.
        InaccessiblePaths = [ "/var" "-/run/nas-secret-runtime" ];
        CapabilityBoundingSet = "";
        IOSchedulingClass = "idle";
        LockPersonality = true;
        MemoryDenyWriteExecute = true;
        Nice = 10;
        NoNewPrivileges = true;
        PrivateDevices = true;
        PrivateTmp = true;
        ProtectClock = true;
        ProtectControlGroups = true;
        ProtectHome = true;
        ProtectHostname = true;
        ProtectKernelLogs = true;
        ProtectKernelModules = true;
        ProtectKernelTunables = true;
        ProtectProc = "invisible";
        RestrictAddressFamilies = [ "AF_UNIX" "AF_INET" "AF_INET6" "AF_NETLINK" ];
        RestrictNamespaces = true;
        RestrictRealtime = true;
        RestrictSUIDSGID = true;
        SocketBindDeny = "any";
        SystemCallArchitectures = "native";
        SystemCallFilter = [ "@system-service" "~@privileged" ];
      };
    };
in
{
  config = lib.mkIf (tasks != { }) {
    assertions = [
      {
        assertion = lib.all (name: builtins.match "[a-z][a-z0-9-]{0,31}" name != null) (lib.attrNames tasks);
        message = "The names in nas.cloudSync.tasks must be at most 32 lowercase letters, digits and hyphens, and start with a letter.";
      }
    ];

    environment.etc."nas-control/cloud-sync.json".text = builtins.toJSON {
      schemaVersion = 1;
      inherit shareRoot recordDirectory;
      tasks = lib.mapAttrs (_: task: {
        inherit (task) direction folder dataset remote maxDelete maxDeletePercent maxAgeDays;
      }) tasks;
    };

    users.users.${readOnlyUser} = {
      description = "Cloud sync of the shares";
      isSystemUser = true;
      group = "copyparty";
    };

    systemd.services = lib.mapAttrs' (name: task: lib.nameValuePair (cloudSyncUnit name) (mkService name task)) tasks;
  };
}
