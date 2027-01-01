{ config, lib, pkgs, nasInternal, ... }:

let
  inherit (nasInternal)
    cfg
    failureAlert
    ntfyOrigin
    observabilitySecretDir
    upsMonitorSystem
  ;
  obs = cfg.observability;
  monitoredUnits = lib.unique (
    [
      "nas-*"
      "podman-*.service"
      "zfs-*"
      "NetworkManager.service"
      "firewalld.service"
      "sshd.service"
      "postgresql.service"
      "authentik.service"
      "authentik-worker.service"
      "copyparty.service"
      "caddy.service"
    ]
    ++ lib.optional cfg.syncthing.enable "syncthing.service"
    ++ lib.optional cfg.vaultwarden.enable "vaultwarden.service"
    ++ lib.optional cfg.virtualization.enable "libvirtd.service"
    ++ lib.optional cfg.backup.enable "hangar-*"
    ++ lib.optional cfg.observability.ntfy.enable "ntfy-sh.service"
  );
  # Units with OnFailure report their failure themselves. Nobody could deliver an alert
  # about the unit that delivers them.
  reportedUnits = [ "nas-alert-watch" ] ++ lib.attrNames
    (lib.filterAttrs (_: unit: lib.intersectLists failureAlert unit.onFailure != [ ]) config.systemd.services);
  # These timers run while the NAS is unlocked. One that stopped, or that never
  # started, raises no failure of its own.
  scheduleTimers = lib.optional cfg.backup.enable "hangar-backup@nas.timer"
    ++ lib.optional (cfg.backup.enable && cfg.backup.restoreVerification.enable) "nas-backup-restore-verify.timer"
    ++ lib.optional cfg.zfsReplication.enable "nas-storage-replication.timer"
    ++ map (name: "${nasInternal.cloudSyncUnit name}.timer") (lib.attrNames cfg.cloudSync.tasks);
  monitorSettings = pkgs.writeText "nas-monitor.json" (builtins.toJSON {
    alerts = cfg.alerting.enable;
    units = monitoredUnits;
    reported = reportedUnits;
    timers = scheduleTimers;
    inherit (cfg) storageRoot;
    warningPercent = obs.thresholds.filesystemWarningPercent;
    criticalPercent = obs.thresholds.filesystemCriticalPercent;
    celsius = obs.thresholds.diskTemperatureCelsius;
    diskHealth = !config.services.smartd.enable;
    ups = lib.optionalString cfg.power.ups.enable upsMonitorSystem;
  });
in
{
  config = lib.mkMerge [
    (lib.mkIf obs.enable {
      # No alert about its own failure: nobody could deliver it.
      systemd.services.nas-alert-watch = {
        description = "Measure the NAS, look for problems and deliver alerts";
        after = [ "ntfy-sh.service" ];
        startLimitIntervalSec = 0;
        path = [ pkgs.smartmontools config.systemd.package ] ++ lib.optional cfg.power.ups.enable pkgs.nut;
        environment.NAS_ALERT_SETTINGS = monitorSettings;
        serviceConfig = {
          Type = "oneshot";
          ExecStart = "${nasInternal.nasAlert}/bin/nas-alert --watch";
          # Runs only after a success. nas-doctor and the heartbeat look at the age.
          ExecStartPost = "${pkgs.coreutils}/bin/touch /run/nas-alert/works";
          RuntimeDirectory = "nas-alert";
          RuntimeDirectoryPreserve = true;
          TimeoutStartSec = "5min";
          LockPersonality = true;
          MemoryDenyWriteExecute = true;
          NoNewPrivileges = true;
          ProtectKernelModules = true;
          RestrictAddressFamilies = [ "AF_INET" "AF_INET6" "AF_UNIX" ];
          RestrictSUIDSGID = true;
        };
      };
    })

    (lib.mkIf obs.ntfy.enable {
      services.ntfy-sh = {
        enable = true;
        environmentFile = "${observabilitySecretDir}/ntfy-environment";
        settings = {
          base-url = ntfyOrigin;
          listen-http = "127.0.0.1:${toString obs.ntfy.port}";
          behind-proxy = true;
          proxy-trusted-hosts = "127.0.0.1/32";
          cache-file = "/var/lib/ntfy-sh/cache.db";
          cache-duration = "7d";
          attachment-cache-dir = "/var/lib/ntfy-sh/attachments";
          attachment-total-size-limit = "1G";
          attachment-file-size-limit = "15M";
        } // lib.optionalAttrs (obs.ntfy.upstreamBaseUrl != "") {
          upstream-base-url = obs.ntfy.upstreamBaseUrl;
        };
      };
      # A crash would otherwise end every alert.
      systemd.services.ntfy-sh.serviceConfig = { Restart = "on-failure"; RestartSec = "5s"; };
    })
  ];
}
