{ config, lib, pkgs, nasInternal, ... }:

let
  inherit (nasInternal)
    cfg
    failureAlert
    ntfyOrigin
    observabilitySecretDir
    powerSecretDir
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
  upsWebSecrets = "/run/nut-webgui-secrets";
  staticAccount = name: id: {
    users.${name} = { isSystemUser = true; uid = id; group = name; };
    groups.${name}.gid = id;
  };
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
    ups = lib.optionalString cfg.power.ups.enable "${cfg.power.ups.web.upsdAddress}:${toString cfg.power.ups.web.upsdPort}";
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

    (lib.mkIf (cfg.power.ups.enable && cfg.power.ups.web.enable) {
      users = staticAccount "nut-webgui" 373;
      # The secrets are readable by root only and the program runs as its own user.
      systemd.services.podman-nut-webgui.serviceConfig = {
        ExecStartPre = lib.mkAfter [
          (pkgs.writeShellScript "nut-webgui-secrets" ''
            set -euo pipefail
            ${pkgs.coreutils}/bin/install -d -m 0700 -o nut-webgui -g nut-webgui ${upsWebSecrets}
            ${pkgs.coreutils}/bin/install -m 0400 -o nut-webgui -g nut-webgui \
              ${lib.escapeShellArg cfg.power.ups.passwordFile} ${upsWebSecrets}/nut-password
            ${pkgs.coreutils}/bin/install -m 0400 -o nut-webgui -g nut-webgui \
              ${powerSecretDir}/nut-webgui-server-key ${upsWebSecrets}/server-key
          '')
        ];
        ExecStopPost = [ "${pkgs.coreutils}/bin/rm -rf -- ${upsWebSecrets}" ];
      };
      virtualisation.oci-containers.containers.nut-webgui = {
        autoStart = false;
        image = cfg.power.ups.web.image;
        # The image's entrypoint writes /etc and changes users, which the
        # read-only root and the dropped capabilities forbid. All settings
        # come from the environment, so start the program directly.
        entrypoint = "/usr/local/bin/nut_webgui";
        cmd = [ "--allow-env" ];
        user = "${toString config.users.users.nut-webgui.uid}:${toString config.users.groups.nut-webgui.gid}";
        volumes = [ "${upsWebSecrets}:/run/secrets:ro" ];
        environment = {
          NUTWG__HTTP_SERVER__BASE_PATH = "/ups";
          NUTWG__HTTP_SERVER__LISTEN = "127.0.0.1";
          NUTWG__HTTP_SERVER__PORT = toString cfg.power.ups.web.port;
          NUTWG__HTTP_SERVER__WORKER_COUNT = "1";
          NUTWG__UPSD__ADDRESS = cfg.power.ups.web.upsdAddress;
          NUTWG__UPSD__PORT = toString cfg.power.ups.web.upsdPort;
          NUTWG__UPSD__USERNAME = cfg.power.ups.monitorUser;
          # nut_webgui reads an env value that names an existing file as that
          # file's contents (v0.11.0 config/cfg_env.rs load_from_env). Point at
          # the container-mounted secret so the password is read at runtime and
          # never enters the Nix store.
          NUTWG__UPSD__PASSWORD = "/run/secrets/nut-password";
          NUTWG__UPSD__POLL_INTERVAL = "2";
          NUTWG__UPSD__POLL_FREQ = "30";
          NUTWG__SERVER_KEY = "/run/secrets/server-key";
          NUTWG__LOG_LEVEL = "info";
        };
        capabilities.ALL = false;
        extraOptions = [
          # upsd listens on the loopback of the host. The loopback guard lets this
          # user connect to upsd alone.
          "--network=host"
          "--security-opt=no-new-privileges"
          "--read-only"
          "--read-only-tmpfs"
          "--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=32m"
          "--memory=256m"
          "--pids-limit=128"
        ];
      };
    })
  ];
}
