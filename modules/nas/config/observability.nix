{ config, lib, pkgs, nasInternal, ... }:

let
  inherit (nasInternal)
    cfg
    failureAlert
    ntfyOrigin
    siteHost
    siteOrigin
    observabilitySecretDir
    powerSecretDir
  ;
  obs = cfg.observability;
  grafana = obs.grafana;
  memoryPolicy = {
    performance = {
      victoriaAllowed = "256MiB";
      victoriaHigh = "384M";
      telemetryInterval = "30s";
      metricBufferLimit = 20000;
    };
    balanced = {
      victoriaAllowed = "96MiB";
      victoriaHigh = "128M";
      telemetryInterval = "60s";
      metricBufferLimit = 10000;
    };
    low-memory = {
      victoriaAllowed = "64MiB";
      victoriaHigh = "96M";
      telemetryInterval = "120s";
      metricBufferLimit = 5000;
    };
  }.${cfg.memoryProfile};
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
    ++ lib.optionals cfg.observability.enable [ "victoriametrics.service" "telegraf.service" ]
    ++ lib.optionals (cfg.observability.enable && cfg.alerting.enable) [ "vmalert-nas.service" "alertmanager.service" ]
    ++ lib.optional (cfg.observability.enable && cfg.alerting.enable && cfg.observability.ntfy.enable) "alertmanager-ntfy.service"
    ++ lib.optional (cfg.observability.enable && cfg.observability.grafana.enable) "grafana.service"
    ++ lib.optional cfg.observability.ntfy.enable "ntfy-sh.service"
  );
  # Units with OnFailure already report immediately, even without Telegraf.
  eventUnits = lib.mapAttrsToList
    (name: _: "${lib.escapeRegex name}${lib.optionalString (lib.hasSuffix "@" name) ".+"}\\.service")
    (lib.filterAttrs (_: unit: lib.intersectLists failureAlert unit.onFailure != [ ]) config.systemd.services);
  # Alertmanager could not deliver an alert about a failed delivery either.
  eventUnitPattern = builtins.toJSON (lib.concatStringsSep "|" (eventUnits ++ [ "nas-alert-pending\\.service" ]));
  # The daily check of the pool warns about the managed root. The critical rule
  # covers it as well, because a pool can fill up within a day.
  filesystems = excluded: ''disk_used_percent{fstype!~"tmpfs|ramfs|overlay"${excluded}}'';
  unmanagedFilesystems = filesystems '',path!=${builtins.toJSON cfg.storageRoot}'';
  smartctlReadOnly = pkgs.writeShellScript "nas-smartctl-readonly" ''
    set -euo pipefail

    die() {
      echo "nas-smartctl-readonly: refused SMART command" >&2
      exit 64
    }

    # Telegraf's smart input uses only two smartctl command shapes:
    #   smartctl --scan [--device=nvme]
    #   smartctl --info --health --attributes --tolerance=verypermissive \
    #     -n MODE --format=brief DEVICE [-d TYPE]
    # Keep the privileged wrapper intentionally narrower than smartctl itself.
    if [[ $# -eq 1 && "$1" == "--scan" ]]; then
      exec ${pkgs.smartmontools}/bin/smartctl "$@"
    fi
    if [[ $# -eq 2 && "$1" == "--scan" && "$2" == "--device=nvme" ]]; then
      exec ${pkgs.smartmontools}/bin/smartctl "$@"
    fi

    [[ $# -ge 8 && $# -le 10 ]] || die
    [[ "$1" == "--info" ]] || die
    [[ "$2" == "--health" ]] || die
    [[ "$3" == "--attributes" ]] || die
    [[ "$4" == "--tolerance=verypermissive" ]] || die
    [[ "$5" == "-n" ]] || die
    case "$6" in
      never|sleep|standby|idle) ;;
      *) die ;;
    esac
    [[ "$7" == "--format=brief" ]] || die
    device="$8"
    [[ "$device" == /dev/* && "$device" != *".."* && "$device" != *$'\n'* ]] || die
    if [[ $# -eq 10 ]]; then
      [[ "$9" == "-d" ]] || die
      [[ "''${10}" =~ ^[A-Za-z0-9_,:+./-]+$ ]] || die
    elif [[ $# -ne 8 ]]; then
      die
    fi

    exec ${pkgs.smartmontools}/bin/smartctl "$@"
  '';
  upsWebSecrets = "/run/nut-webgui-secrets";
  staticAccount = name: id: {
    users.${name} = { isSystemUser = true; uid = id; group = name; };
    groups.${name}.gid = id;
  };
  victoriaMetricsUrl = "http://127.0.0.1:${toString obs.victoriaMetricsPort}/victoriametrics";
  dashboardJson = builtins.toJSON {
    annotations.list = [ ];
    editable = true;
    fiscalYearStartMonth = 0;
    graphTooltip = 1;
    links = [ ];
    panels = [
      {
        type = "stat";
        title = "Telemetry sources reporting";
        id = 1;
        gridPos = { h = 6; w = 6; x = 0; y = 0; };
        datasource = { type = "victoriametrics-metrics-datasource"; uid = "nas-victoriametrics"; };
        targets = [ { refId = "A"; expr = "count(system_uptime)"; } ];
      }
      {
        type = "timeseries";
        title = "CPU busy";
        id = 2;
        gridPos = { h = 8; w = 18; x = 6; y = 0; };
        datasource = { type = "victoriametrics-metrics-datasource"; uid = "nas-victoriametrics"; };
        fieldConfig.defaults.unit = "percent";
        targets = [
          {
            refId = "A";
            expr = ''cpu_usage_active{cpu="cpu-total"}'';
            legendFormat = "{{host}}";
          }
        ];
      }
      {
        type = "timeseries";
        title = "Filesystem available";
        id = 3;
        gridPos = { h = 8; w = 12; x = 0; y = 8; };
        datasource = { type = "victoriametrics-metrics-datasource"; uid = "nas-victoriametrics"; };
        fieldConfig.defaults.unit = "percent";
        targets = [
          {
            refId = "A";
            expr = ''100 - disk_used_percent{fstype!~"tmpfs|ramfs|overlay"}'';
            legendFormat = "{{path}}";
          }
        ];
      }
      {
        type = "timeseries";
        title = "Disk temperatures";
        id = 4;
        gridPos = { h = 8; w = 12; x = 12; y = 8; };
        datasource = { type = "victoriametrics-metrics-datasource"; uid = "nas-victoriametrics"; };
        fieldConfig.defaults.unit = "celsius";
        targets = [
          {
            refId = "A";
            expr = "smart_device_temp_c";
            legendFormat = "{{device}}";
          }
        ];
      }
    ];
    refresh = "30s";
    schemaVersion = 40;
    tags = [ "nas" "overview" "victoriametrics" ];
    templating.list = [ ];
    time = { from = "now-6h"; to = "now"; };
    timezone = "browser";
    title = "NAS Overview";
    uid = "nas-overview";
    version = 2;
  };
  dashboardDir = pkgs.runCommand "nas-grafana-dashboards" { } ''
    mkdir -p "$out"
    cat > "$out/nas-overview.json" <<'JSON'
    ${dashboardJson}
    JSON
  '';
  upsRules = lib.concatMapStrings (rule: lib.concatLines [
    "      - alert: ${rule.name}"
    "        expr: upsd_status_flags{status_${rule.flag}=\"true\"}"
    "        for: ${rule.after}"
    "        labels:"
    "          severity: ${rule.severity}"
    "        annotations:"
    "          summary: \"${rule.summary}\""
    "          description: \"UPS {{ $labels.ups_name }} on {{ $labels.host }}: ${rule.summary}.\""
  ]) [
    { name = "NasUpsOnBattery"; flag = "OB"; after = "1m"; severity = "warning"; summary = "The power is out and the UPS runs on battery"; }
    { name = "NasUpsBatteryLow"; flag = "LB"; after = "0m"; severity = "critical"; summary = "The UPS battery is nearly empty"; }
    { name = "NasUpsReplaceBattery"; flag = "RB"; after = "10m"; severity = "warning"; summary = "The UPS battery must be replaced"; }
  ];
  # These timers run while the NAS is unlocked. One that stopped, or that never
  # started, raises no failure of its own.
  scheduleTimers = lib.optional cfg.backup.enable "hangar-backup@nas.timer"
    ++ lib.optional (cfg.backup.enable && cfg.backup.restoreVerification.enable) "nas-backup-restore-verify.timer"
    ++ lib.optional cfg.zfsReplication.enable "nas-storage-replication.timer"
    ++ map (name: "${nasInternal.cloudSyncUnit name}.timer") (lib.attrNames cfg.cloudSync.tasks);
  scheduleRules = lib.concatMapStrings (timer: lib.concatLines [
    "      - alert: NasBackupScheduleStopped"
    "        expr: absent(systemd_units_active_code{name=\"${timer}\"} == 0)"
    "        for: 1h"
    "        labels:"
    "          severity: critical"
    "        annotations:"
    "          summary: \"${timer} does not run\""
    "          description: \"No run is scheduled. For hangar-backup@nas.timer choose a repository in the job NAS of Hangar and enable the job. For another one read systemctl status ${timer} and nas-doctor.\""
  ]) scheduleTimers;
  rules = pkgs.writeText "nas-vmalert-rules.yml" ''
    groups:
      - name: nas-host
        rules:
          - alert: NasTelemetryStale
            # A stopped collector produces no series at all, so the age check
            # alone can never fire; absent() covers that case.
            expr: absent(system_uptime) or (time() - timestamp(system_uptime) > 180)
            for: 2m
            labels:
              severity: critical
            annotations:
              summary: "NAS telemetry is stale"
              description: "Telegraf has not delivered current host telemetry for more than three minutes."
          - alert: NasSystemdUnitFailed
            expr: systemd_units_active_code{name!~${eventUnitPattern}} == 3
            for: 2m
            labels:
              severity: critical
            annotations:
              summary: "A systemd unit failed"
              description: "{{ $labels.name }} is in the failed state on {{ $labels.host }}."
          - alert: NasFilesystemLowSpace
            expr: 100 - ${unmanagedFilesystems} < ${toString obs.thresholds.filesystemWarningPercent}
            for: 15m
            labels:
              severity: warning
            annotations:
              summary: "Filesystem space is low"
              description: "{{ $labels.path }} on {{ $labels.host }} has less than ${toString obs.thresholds.filesystemWarningPercent}% available."
          - alert: NasFilesystemCriticalSpace
            expr: 100 - ${filesystems ""} < ${toString obs.thresholds.filesystemCriticalPercent}
            for: 5m
            labels:
              severity: critical
            annotations:
              summary: "Filesystem space is critically low"
              description: "{{ $labels.path }} on {{ $labels.host }} has less than ${toString obs.thresholds.filesystemCriticalPercent}% available."
    ${lib.optionalString (!config.services.smartd.enable) (lib.concatLines [
      "      - alert: NasSmartHealthFailed"
      "        expr: smart_device_health_ok == 0"
      "        for: 2m"
      "        labels:"
      "          severity: critical"
      "        annotations:"
      "          summary: \"SMART health check failed\""
      "          description: \"{{ $labels.device }} on {{ $labels.host }} reports a failed SMART status.\""
    ])}
          - alert: NasDiskTemperatureHigh
            expr: smart_device_temp_c > ${toString obs.thresholds.diskTemperatureCelsius}
            for: 10m
            labels:
              severity: warning
            annotations:
              summary: "Disk temperature is high"
              description: "{{ $labels.device }} is above ${toString obs.thresholds.diskTemperatureCelsius}°C."
    ${lib.optionalString cfg.power.ups.enable upsRules}
    ${scheduleRules}
  '';
in
{
  config = lib.mkMerge [
    (lib.mkIf obs.enable {
      services.victoriametrics = {
        enable = true;
        listenAddress = "127.0.0.1:${toString obs.victoriaMetricsPort}";
        stateDir = "victoriametrics";
        retentionPeriod = obs.retentionTime;
        extraOptions = [
          "-http.pathPrefix=/victoriametrics"
          "-usePromCompatibleNaming"
          "-memory.allowedBytes=${memoryPolicy.victoriaAllowed}"
        ];
      };

      # Collect directly into VictoriaMetrics to keep the resident stack small.
      services.telegraf = {
        enable = true;
        extraConfig = {
          agent = {
            interval = memoryPolicy.telemetryInterval;
            round_interval = true;
            flush_interval = memoryPolicy.telemetryInterval;
            flush_jitter = "2s";
            metric_batch_size = 1000;
            metric_buffer_limit = memoryPolicy.metricBufferLimit;
            collection_jitter = "2s";
            omit_hostname = false;
          };
          outputs.influxdb = {
            urls = [ victoriaMetricsUrl ];
            database = "nas";
            skip_database_creation = true;
            timeout = "10s";
            content_encoding = "gzip";
          };
          processors.converter = [
            {
              namepass = [ "smart_device" ];
              fields.float = [ "health_ok" ];
            }
          ];
          inputs = {
            cpu = {
              percpu = true;
              totalcpu = true;
              collect_cpu_time = false;
              report_active = true;
            };
            disk = {
              ignore_fs = [ "tmpfs" "devtmpfs" "devfs" "iso9660" "overlay" "aufs" "squashfs" ];
            };
            diskio = { };
            kernel = { };
            mem = { };
            processes = { };
            swap = { };
            system = { };
            systemd_units = [
              {
                pattern = lib.concatStringsSep " " monitoredUnits;
                scope = "system";
                collect_disabled_units = false;
                details = false;
                timeout = "5s";
              }
            ] ++ lib.optional (scheduleTimers != [ ]) {
              pattern = lib.concatStringsSep " " scheduleTimers;
              unittype = "timer";
              scope = "system";
              timeout = "5s";
            };
            zfs = { };
            smart = {
              path_smartctl = "${smartctlReadOnly}";
              use_sudo = true;
              nocheck = "standby";
              attributes = false;
              timeout = "30s";
              read_method = "sequential";
            };
          } // lib.optionalAttrs cfg.power.ups.enable {
            upsd = {
              server = cfg.power.ups.web.upsdAddress;
              port = cfg.power.ups.web.upsdPort;
              force_float = true;
              stringify_ids = true;
            };
          };
        };
      };

      security.sudo.extraRules = [
        {
          users = [ "telegraf" ];
          commands = [
            {
              command = "${smartctlReadOnly}";
              options = [ "NOPASSWD" "NOSETENV" ];
            }
          ];
        }
      ];

      systemd.services.victoriametrics.serviceConfig.MemoryHigh = memoryPolicy.victoriaHigh;

      systemd.services.telegraf = {
        after = [ "victoriametrics.service" ];
        requires = [ "victoriametrics.service" ];
        # SMART scans run sudo. Only the wrapper in /run/wrappers/bin is setuid;
        # the path option adds "/bin" itself.
        path = [ "/run/wrappers" ];
        serviceConfig = {
          AmbientCapabilities = lib.mkForce [ ];
          RestrictAddressFamilies = [ "AF_INET" "AF_INET6" "AF_UNIX" ];
          PrivateTmp = true;
          ProtectHome = true;
          ProtectSystem = "strict";
          ProtectKernelTunables = true;
          ProtectKernelModules = true;
          ProtectControlGroups = true;
          RestrictSUIDSGID = true;
          LockPersonality = true;
          MemoryDenyWriteExecute = true;
        };
      };

      services.vmalert.instances.nas = lib.mkIf cfg.alerting.enable {
        enable = true;
        settings = {
          "datasource.url" = victoriaMetricsUrl;
          "remoteRead.url" = victoriaMetricsUrl;
          "remoteWrite.url" = victoriaMetricsUrl;
          "notifier.url" = [ "http://127.0.0.1:${toString obs.alertmanagerPort}" ];
          "httpListenAddr" = "127.0.0.1:${toString obs.vmalertPort}";
          "evaluationInterval" = "30s";
          rule = lib.mkOverride 90 [ rules ];
        };
      };

      services.prometheus.alertmanager = lib.mkIf cfg.alerting.enable {
        enable = true;
        listenAddress = "127.0.0.1";
        port = obs.alertmanagerPort;
        webExternalUrl = "${siteOrigin}/alerts/";
        extraFlags = [
          "--cluster.listen-address="
          "--web.route-prefix=/"
        ];
        configuration = let
          ntfyReceiver = name: sendResolved: {
            inherit name;
            webhook_configs = [{
              url = "http://127.0.0.1:${toString obs.alertNtfyBridgePort}/hook";
              send_resolved = sendResolved;
            }];
          };
        in {
          route = {
            receiver = "ntfy";
            group_by = [ "..." ];
            # Batch simultaneous firings so a warning is not delivered before
            # its related critical alert has been observed by the same group.
            group_wait = "30s";
            group_interval = "1m";
            repeat_interval = "4h";
            routes = [{
              matchers = [ ''alertname="NasEvent"'' ];
              receiver = "nas-events";
              # One-shot events expire after a day, with time for the bridge
              # to recover from an ntfy outage. nas-alert submits them again
              # after a restart. Until Alertmanager forgets what it sent, which
              # is after 120 hours, that causes no second notification.
              repeat_interval = "120h";
            }];
          };
          inhibit_rules = lib.optional (!config.services.smartd.enable) {
            # SMART failure supersedes the temperature warning for the same
            # disk on the same host.
            source_matchers = [ ''alertname="NasSmartHealthFailed"'' ];
            target_matchers = [ ''alertname="NasDiskTemperatureHigh"'' ];
            equal = [
              "host"
              "device"
            ];
          } ++ [
            {
              # Critical space supersedes the warning for the same filesystem.
              source_matchers = [ ''alertname="NasFilesystemCriticalSpace"'' ];
              target_matchers = [ ''alertname="NasFilesystemLowSpace"'' ];
              equal = [
                "host"
                "path"
              ];
            }
          ];
          receivers = [
            (ntfyReceiver "ntfy" true)
            (ntfyReceiver "nas-events" false)
          ];
        };
      };

      services.prometheus.alertmanager-ntfy = lib.mkIf cfg.alerting.enable {
        enable = true;
        settings = {
          http.addr = "127.0.0.1:${toString obs.alertNtfyBridgePort}";
          ntfy = {
            baseurl = "http://127.0.0.1:${toString obs.ntfy.port}";
            notification.topic = "";
          };
        };
      };

      services.grafana = lib.mkIf grafana.enable {
        enable = true;
        declarativePlugins = [ pkgs.grafanaPlugins.victoriametrics-metrics-datasource ];
        settings = {
          server = {
            # Grafana believes the identity headers of whoever connects. Only its
            # group, which Caddy joins, may open this socket.
            protocol = "socket";
            socket = "/run/grafana/grafana.sock";
            socket_mode = "0660";
            domain = siteHost;
            root_url = "${siteOrigin}/metrics/";
            serve_from_sub_path = true;
          };
          security = {
            secret_key = "$__file{${observabilitySecretDir}/grafana-secret-key}";
            disable_gravatar = true;
            cookie_secure = true;
            cookie_samesite = "strict";
            allow_embedding = true;
          };
          users = {
            allow_sign_up = false;
            allow_org_create = false;
            auto_assign_org = true;
            auto_assign_org_role = "Admin";
          };
          auth.disable_login_form = true;
          "auth.proxy" = {
            enabled = true;
            header_name = "X-WEBAUTH-USER";
            header_property = "username";
            auto_sign_up = true;
            sync_ttl = 5;
            headers = "Name:X-WEBAUTH-NAME Email:X-WEBAUTH-EMAIL Role:X-WEBAUTH-ROLE";
            enable_login_token = false;
          };
          analytics = {
            reporting_enabled = false;
            check_for_updates = false;
            check_for_plugin_updates = false;
          };
        };
        provision = {
          enable = true;
          datasources.settings = {
            apiVersion = 1;
            datasources = [
              {
                name = "VictoriaMetrics";
                uid = "nas-victoriametrics";
                type = "victoriametrics-metrics-datasource";
                access = "proxy";
                url = victoriaMetricsUrl;
                isDefault = true;
                editable = false;
              }
            ];
          };
          dashboards.settings = {
            apiVersion = 1;
            providers = [
              {
                name = "NAS defaults";
                orgId = 1;
                folder = "NAS";
                type = "file";
                disableDeletion = true;
                updateIntervalSeconds = 60;
                allowUiUpdates = true;
                options.path = dashboardDir;
              }
            ];
          };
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

    (lib.mkIf obs.enable {
      # The loopback guard names users by number, so services with a dynamic user
      # get a fixed one. systemd needs the same number for the group.
      users = lib.mkMerge (lib.mapAttrsToList staticAccount ({
        victoriametrics = 370;
      } // lib.optionalAttrs cfg.alerting.enable {
        vmalert-nas = 371;
        alertmanager = 372;
      }));
      systemd.services.caddy.serviceConfig.SupplementaryGroups = lib.mkIf grafana.enable [ "grafana" ];
    })

    (lib.mkIf (obs.enable || obs.ntfy.enable) {
      users.groups.nas-observability.gid = obs.serviceGid;
      users.users.nas-observability = {
        isSystemUser = true;
        uid = obs.serviceUid;
        group = "nas-observability";
        home = "/var/lib/nas-observability";
        createHome = true;
      };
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
