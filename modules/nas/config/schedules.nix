{ config, lib, nasInternal, ... }:

# The appliance's own timers. Hangar has those of the backups. They run only while the NAS is unlocked and catch
# up a run that was missed while it was off or locked.
let
  inherit (nasInternal) cfg cloudSyncUnit protectedServiceUnits;
  whileUnlocked = timerConfig: {
    wantedBy = [ "nas-protected-services.target" ];
    partOf = [ "nas-protected-services.target" ];
    inherit timerConfig;
  };
  calendar = expression: randomizedDelaySec: whileUnlocked {
    OnCalendar = expression;
    RandomizedDelaySec = randomizedDelaySec;
    Persistent = true;
  };
  every = interval: whileUnlocked {
    OnActiveSec = interval;
    OnUnitActiveSec = interval;
  };
  daily = calendar "*-*-* 06:00" "30min";
in
{
  config.systemd.targets.nas-protected-services = {
    description = "NAS core services enabled after KeePassXC secret activation";
    requires = protectedServiceUnits;
    wants = [ "network-online.target" ];
    after = [ "network-online.target" ] ++ protectedServiceUnits;
  };

  config.systemd.timers = {
    nas-storage-pool-health = calendar "hourly" "5min";
    nas-storage-snapshots = calendar "hourly" "0";
    nas-storage-capacity-health = daily;
    nas-storage-record = calendar "hourly" "5min";
    nas-storage-scrub = calendar "Sun *-*-1..7 03:00" "2h";
    nas-storage-snapshot-health = daily;
    nas-doctor = daily;
    nas-identity-sync = every cfg.identity.syncInterval;
    nas-podman-image-prune = calendar "weekly" "6h";
    nas-application-updates = calendar "*-*-* 04:00" "1h";
  }
  // lib.optionalAttrs (cfg.alerting.enable && cfg.observability.ntfy.enable) {
    # By the clock, so that the next run does not depend on how the last one ended.
    # A missed run needs no catching up.
    nas-alert-pending = whileUnlocked { OnCalendar = "minutely"; AccuracySec = "15s"; };
  }
  // lib.optionalAttrs (cfg.alerting.heartbeatUrl != null) {
    nas-heartbeat = every "5min";
  }
  // lib.optionalAttrs cfg.syncthing.enable {
    nas-syncthing-sync = every cfg.identity.syncInterval;
  }
  // lib.optionalAttrs (cfg.backup.enable && cfg.backup.restoreVerification.enable) {
    nas-backup-restore-verify = calendar cfg.backup.restoreVerification.onCalendar "6h";
  }
  // lib.optionalAttrs cfg.zfsReplication.enable {
    nas-storage-replication = calendar cfg.zfsReplication.onCalendar "2h";
  }
  // lib.optionalAttrs (cfg.installationReady && cfg.autoUpdate.enable) {
    nas-auto-update = calendar cfg.autoUpdate.onCalendar "1h";
  }
  // lib.mapAttrs' (name: task: lib.nameValuePair (cloudSyncUnit name) (calendar task.onCalendar "1h")) cfg.cloudSync.tasks;
}
