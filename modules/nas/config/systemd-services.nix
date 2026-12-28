{ config, lib, pkgs, nasInternal, ... }:

let
  inherit (nasInternal)
    authentikApiTokenFile
    authentikDataDir
    authentikEnvironmentFile
    authentikRuntimeApiTokenFile
    authentikRuntimeEnvironmentFile
    authentikPort
    caddyBackendUnits
    caddyCaExportDir
    caddyCaExportPath
    caddyInternalCaPath
    cfg
    copypartyDataDir
    copypartyMountRoot
    failureAlert
    nasAlert
    nasControl
    nasDoctor
    nasIdentitySync
    nasSetup
    nasUpdate
    nasSanoid
    nasStorage
    observabilitySecretDir
    postgresqlDataDir
    powerSecretDir
    secretRoot
    shareRoot
    syncthingDataDir
    syncthingGuiPort
    vaultwardenDataDir
    vaultwardenSecretDir
    vmStoragePath
    storageChoice
    storageChoiceFile
    storageKeyPath
  ;

  # Both identity reconcilers talk to services on loopback, to the name service
  # and to the journal. Root needs no capability to read the secrets, which it
  # owns. Neither starts a unit or another program with more rights.
  reconcilerSandbox = {
    IPAddressAllow = "localhost";
    IPAddressDeny = "any";
    LockPersonality = true;
    MemoryDenyWriteExecute = true;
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
    ProtectSystem = "strict";
    RestrictAddressFamilies = [ "AF_UNIX" "AF_INET" ];
    RestrictNamespaces = true;
    RestrictRealtime = true;
    SocketBindDeny = "any";
    SystemCallArchitectures = "native";
    SystemCallFilter = [ "@system-service" ];
    UMask = "0077";
  };
in
{
  config.systemd.services = {
    nas-first-login = lib.mkIf cfg.firstStart.enable {
      description = "Create the disposable local administrator for first-start setup";
      wantedBy = [ "multi-user.target" ];
      # The console shows the password above its first login prompt.
      before = [ "nas-first-start.service" "systemd-user-sessions.service" ];
      unitConfig.ConditionPathExists = "!/var/lib/nas-setup/state.json";
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        ExecCondition = "${nasSetup}/bin/nas-setup check-first-start-admission";
        ExecStart = "${nasSetup}/bin/nas-setup prepare-first-login";
        NoNewPrivileges = false;
        UMask = "0077";
      };
    };

    nas-first-start = lib.mkIf cfg.firstStart.enable {
      description = "Prepare the automatic NixOS NAS first-start workflow";
      wantedBy = [ "multi-user.target" ];
      wants = [ "nas-first-login.service" ];
      after = [ "nas-first-login.service" "local-fs.target" ];
      serviceConfig = {
        Type = "oneshot";
        StateDirectory = "nas-first-start";
        StateDirectoryMode = "0755";
        ExecStart = "${nasSetup}/bin/nas-setup prepare-first-start --config ${lib.escapeShellArg cfg.firstStart.configFile}";
        NoNewPrivileges = true;
        PrivateTmp = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        ReadOnlyPaths = [ "-${cfg.firstStart.configFile}" ];
        ReadWritePaths = [ "/var/lib/nas-first-start" ];
        RestrictAddressFamilies = [ "AF_UNIX" ];
        UMask = "0022";
        RemainAfterExit = true;
      };
    };

    nas-protected-restart = {
      description = "Restart protected NAS services under the shared operation coordinator";
      wantedBy = lib.mkOverride 90 [ ];
      serviceConfig = {
        Type = "oneshot";
        ExecStart = "${nasControl}/bin/nas-operation-run --action protected-restart --class identity --class runtime -- ${pkgs.systemd}/bin/systemctl restart nas-protected-services.target";
        NoNewPrivileges = false;
      };
    };

    nas-storage-unlock = {
      description = "Import, unlock and mount the pool of the NAS";
      wantedBy = lib.mkOverride 90 [ ];
      partOf = [ "nas-protected-services.target" ];
      requires = [ "zfs.target" ];
      after = [ "zfs.target" ];
      before = [ "nas-storage-mount-guard.service" ];
      unitConfig.ConditionPathExists = [ storageKeyPath "${secretRoot}/ready" ];
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        ExecStart = "${nasStorage}/bin/nas-storage unlock";
        NoNewPrivileges = false;
      };
    };

    nas-storage-mount-guard = {
      description = "Verify the exact NAS volume and mountpoint";
      partOf = [ "nas-protected-services.target" ];
      wants = [ "zfs.target" ];
      requires = [ "nas-storage-unlock.service" ];
      after = [ "zfs.target" "nas-storage-unlock.service" ];
      unitConfig = {
        AssertPathIsMountPoint = cfg.storageRoot;
        ConditionPathExists = [ "/var/lib/nas-setup/state.json" ];
      };
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        ExecStart = "${nasStorage}/bin/nas-storage mount-check";
        # The dataset may be created after boot (first-start setup creates the
        # pool and mounts it at runtime), in which case the boot-time tmpfiles
        # pass only materialized ${cfg.storageRoot}/* as plain root-filesystem
        # directories that the new mount shadows. Re-apply the rules scoped to
        # the ZFS root so per-type app directories (postgresql, authentik,
        # nas-control, ...) exist behind the mount before any protected
        # service starts. Idempotent; no-op when the dirs already exist.
        ExecStartPost = "${pkgs.systemd}/bin/systemd-tmpfiles --create --graceful --prefix ${cfg.storageRoot}";
      };
    };

    postgresql = {
      wantedBy = lib.mkOverride 90 [ ];
      partOf = [ "nas-protected-services.target" ];
      before = [ "authentik-migrate.service" ];
      requires = [ "nas-control-plane-prepare.service" ];
      after = [ "nas-control-plane-prepare.service" ];
      unitConfig.RequiresMountsFor = [ ];
    };

    # The runtime selector always writes the environment, so its absence is a
    # fault. A failed condition would let the protected target count as started.
    authentik-migrate = {
      onFailure = failureAlert;
      # The first-boot Authentik runtime exists before protected secrets are
      # activated. Enable the transaction directly so it cannot be
      # skipped when Caddy is already running during a generation switch.
      wantedBy = lib.mkOverride 90 [ "multi-user.target" ];
      partOf = [ "nas-protected-services.target" ];
      unitConfig.AssertPathExists = authentikRuntimeEnvironmentFile;
    };

    authentik-worker = {
      onFailure = failureAlert;
      wantedBy = lib.mkOverride 90 [ "multi-user.target" ];
      partOf = [ "nas-protected-services.target" ];
      unitConfig.AssertPathExists = authentikRuntimeEnvironmentFile;
    };

    authentik = {
      onFailure = failureAlert;
      wantedBy = lib.mkOverride 90 [ "multi-user.target" ];
      partOf = [ "nas-protected-services.target" ];
      unitConfig.AssertPathExists = authentikRuntimeEnvironmentFile;
    };

    nas-identity-bootstrap = {
      description = "Reconcile the Authentik portal provider before starting its proxy outpost";
      # Authentik is ordered after runtime selection, which creates the token
      # this unit requires. Starting from multi-user.target races that token.
      wantedBy = [ "authentik.service" ];
      requires = [ "authentik.service" ];
      after = [ "authentik.service" ];
      unitConfig.ConditionPathExists = [
        authentikRuntimeApiTokenFile
        "!/var/lib/nas-setup/state.json"
      ];
      environment = {
        NAS_AUTHENTIK_BOOTSTRAP_TOKEN_FILE = authentikRuntimeApiTokenFile;
        NAS_PUBLIC_HOST = cfg.identity.publicHost;
      };
      serviceConfig = {
        Type = "oneshot";
        ExecCondition = "${nasSetup}/bin/nas-setup check-first-start-admission";
        ExecStart = pkgs.writeShellScript "nas-identity-bootstrap" ''
          set -u
          ${nasControl}/bin/nas-operation-run \
            --action identity-bootstrap --class identity --class runtime -- \
            ${nasIdentitySync}/bin/nas-identity-sync bootstrap
          rc=$?
          # An active first-start transaction owns bootstrap reconciliation.
          # Treat its lock as a successful handoff so protected-service startup
          # cannot wait on the transaction that is waiting for this unit.
          [[ "$rc" -eq 0 || "$rc" -eq 75 ]] && exit 0
          exit "$rc"
        '';
        ExecStartPost = "${pkgs.systemd}/bin/systemctl start --no-block nas-authentik-proxy-outpost.service";
        Restart = "on-failure";
        RestartSec = "5s";
        NoNewPrivileges = true;
        PrivateTmp = true;
        ProtectHome = true;
        ProtectSystem = "strict";
        ReadWritePaths = [ "/run/lock" "/run/nas-operations" ];
        RestrictAddressFamilies = [ "AF_UNIX" "AF_INET" ];
        UMask = "0077";
      };
    };

    nas-identity-sync = {
      description = "Validate Authentik NAS identity policy";
      wantedBy = lib.mkOverride 90 [ ];
      partOf = [ "nas-protected-services.target" ];
      requires = [ "authentik.service" ];
      after = [ "authentik.service" ];
      onFailure = failureAlert;
      # A permanent error ends in the failed state instead of a retry loop.
      startLimitIntervalSec = 300;
      startLimitBurst = 10;
      unitConfig.ConditionPathExists = [
        "${secretRoot}/ready"
        authentikApiTokenFile
        "/var/lib/nas-setup/state.json"
        "/run/nas-control/effective.json"
      ];
      serviceConfig = {
        Type = "oneshot";
        # Authentik restarts and feature reconciliation can briefly hold the
        # runtime operation class. Retry the timer-triggered validation after
        # that transient coordination conflict instead of leaving the target
        # failed until the next timer tick.
        # Bootstrap reconciliation runs pre-setup through
        # nas-identity-bootstrap.service and inside the first-start transaction;
        # the bootstrap token is retired by setup, so steady-state validation
        # uses the scoped runtime token via status only.
        Restart = "on-failure";
        RestartSec = "5s";
        ExecStart = "${nasIdentitySync}/bin/nas-identity-sync status";
      } // reconcilerSandbox // {
        # It reads Authentik and writes nothing.
        CapabilityBoundingSet = "";
        RestrictSUIDSGID = true;
      };
      environment.NAS_PUBLIC_HOST = cfg.identity.publicHost;
    };

    nas-copyparty-share-root = {
      description = "Prepare the ZFS-backed CopyParty share root";
      partOf = [ "nas-protected-services.target" ];
      before = [ "copyparty.service" ];
      requires = [ "nas-storage-mount-guard.service" ];
      after = [ "nas-storage-mount-guard.service" ];
      unitConfig = {
        ConditionPathIsMountPoint = cfg.storageRoot;
      };
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        ExecStart = [
          "${pkgs.coreutils}/bin/install -d -m 2770 -o copyparty -g copyparty ${lib.escapeShellArg shareRoot}"
          "${pkgs.coreutils}/bin/install -d -m 2770 -o copyparty -g copyparty ${lib.escapeShellArg (shareRoot + "/admin")}"
          "${pkgs.coreutils}/bin/install -d -m 2770 -o copyparty -g copyparty ${lib.escapeShellArg (shareRoot + "/users")}"
        ] ++ lib.optional cfg.tftp.enable
          "${pkgs.coreutils}/bin/install -d -m 2770 -o copyparty -g copyparty ${lib.escapeShellArg (shareRoot + "/tftp")}";
      };
    };

    nas-existing-datasets = lib.mkIf (cfg.existingDatasets != { }) {
      description = "Show the datasets of another system in the share tree";
      onFailure = failureAlert;
      wantedBy = [ "nas-protected-services.target" ];
      partOf = [ "nas-protected-services.target" ];
      requires = [ "nas-copyparty-share-root.service" ];
      after = [ "nas-copyparty-share-root.service" ];
      before = [ "copyparty.service" "syncthing.service" "nas-managed-services-reconcile.service" ];
      unitConfig.ConditionPathIsMountPoint = cfg.storageRoot;
      # Without a sandbox, because a mount has to reach the whole system.
      # nas-storage lock unmounts the datasets again.
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        ExecStart = "${nasStorage}/bin/nas-storage mount-existing";
      };
    };

    # zfs mount -a would also mount every dataset that came with an existing
    # pool, at a path that another system chose. The NAS mounts its own.
    zfs-mount.enable = lib.mkDefault false;

    copyparty = {
      onFailure = failureAlert;
      wantedBy = lib.mkOverride 90 [ ];
      partOf = [ "nas-protected-services.target" ];
      requires = [ "nas-storage-mount-guard.service" "nas-copyparty-share-root.service" ];
      after = [ "nas-storage-mount-guard.service" "nas-copyparty-share-root.service" ];
      unitConfig = {
        RequiresMountsFor = [ cfg.storageRoot copypartyDataDir ];
        ConditionPathExists = "${secretRoot}/ready";
        ConditionPathIsMountPoint = cfg.storageRoot;
      };
      serviceConfig = {
        RuntimeDirectoryMode = lib.mkOverride 90 "0750";
        UMask = lib.mkForce "0007";
        BindPaths = lib.mkOverride 90 [
          copypartyDataDir
          "/var/cache/copyparty"
          "${shareRoot}:${copypartyMountRoot}"
        ];
        BindReadOnlyPaths = lib.mkAfter [ "/etc/passwd" ];
      };
    };

    nas-vm-storage = lib.mkIf cfg.virtualization.enable {
      description = "Create the libvirt VM storage directory on ZFS";
      requires = [ "nas-storage-mount-guard.service" ];
      after = [ "nas-storage-mount-guard.service" ];
      unitConfig = {
        ConditionPathIsMountPoint = cfg.storageRoot;
      };
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        ExecStartPre = "${pkgs.util-linux}/bin/mountpoint --quiet -- ${lib.escapeShellArg cfg.storageRoot}";
        ExecStart = "${pkgs.coreutils}/bin/install -d -m 2770 -o qemu-libvirtd -g libvirtd ${lib.escapeShellArg vmStoragePath}";
      };
    };

    nas-vm-storage-pool = lib.mkIf cfg.virtualization.enable {
      description = "Define the libvirt storage pool of the NAS";
      wantedBy = lib.mkOverride 90 [ "nas-protected-services.target" ];
      requires = [ "nas-vm-storage.service" ];
      after = [ "libvirtd.service" "nas-vm-storage.service" ];
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        ExecStart = pkgs.writeShellScript "nas-vm-storage-pool" ''
          set -euo pipefail
          pool=nas-storage
          target=${lib.escapeShellArg vmStoragePath}
          virsh=${pkgs.libvirt}/bin/virsh
          if "$virsh" pool-info "$pool" >/dev/null 2>&1; then
            current="$($virsh pool-dumpxml "$pool" | ${lib.getExe' pkgs.libxml2 "xmllint"} --xpath 'string(/pool/target/path)' -)"
            [[ "$current" == "$target" ]] || {
              echo "libvirt pool $pool targets $current instead of $target" >&2
              exit 1
            }
          else
            "$virsh" pool-define-as "$pool" dir --target "$target" >/dev/null
          fi
          "$virsh" pool-info "$pool" | grep 'State:.*running' >/dev/null || "$virsh" pool-start "$pool" >/dev/null
          "$virsh" pool-autostart "$pool" >/dev/null
        '';
      };
    };

    libvirtd = lib.mkIf cfg.virtualization.enable {
      onFailure = failureAlert;
      wantedBy = lib.mkOverride 90 [ "nas-protected-services.target" ];
      partOf = [ "nas-protected-services.target" ];
      unitConfig = {
        ConditionPathIsMountPoint = cfg.storageRoot;
        ConditionPathExists = [ "${secretRoot}/ready" storageKeyPath ];
      };
    };

    syncthing = lib.mkIf cfg.syncthing.enable {
      onFailure = failureAlert;
      wantedBy = lib.mkOverride 90 [ ];
      partOf = [ "nas-protected-services.target" ];
      environment = {
        STNODEFAULTFOLDER = "1";
        GOMEMLIMIT = "192MiB";
      };
      requires = [ "nas-storage-mount-guard.service" "nas-copyparty-share-root.service" ];
      after = [ "nas-storage-mount-guard.service" "nas-copyparty-share-root.service" "network-online.target" ];
      wants = [ "network-online.target" ];
      unitConfig = {
        RequiresMountsFor = [ cfg.storageRoot syncthingDataDir ];
        ConditionPathIsMountPoint = cfg.storageRoot;
        ConditionPathExists = [ "${secretRoot}/ready" storageKeyPath ];
      };
      serviceConfig = {
        UMask = "0007";
        ReadWritePaths = [ syncthingDataDir "${shareRoot}/users" ];
      };
    };

    # It writes services.syncthing.settings into the running program.
    syncthing-init = lib.mkIf cfg.syncthing.enable {
      onFailure = failureAlert;
      wantedBy = lib.mkOverride 90 [ "syncthing.service" ];
      partOf = [ "nas-protected-services.target" ];
      requires = [ "syncthing.service" ];
      after = [ "syncthing.service" ];
      unitConfig.ConditionPathExists = [ "${secretRoot}/ready" storageKeyPath ];
    };

    nas-syncthing-sync = lib.mkIf cfg.syncthing.enable {
      description = "Reconcile Authentik-owned Syncthing folders and devices";
      onFailure = failureAlert;
      wantedBy = lib.mkOverride 90 [ ];
      partOf = [ "nas-protected-services.target" ];
      # Managed Services V2 decides whether Syncthing runs. Requires= would start
      # it again after an administrator turned it off.
      requires = [ "authentik.service" ];
      after = [ "authentik.service" "syncthing.service" ];
      unitConfig.ConditionPathExists = authentikApiTokenFile;
      serviceConfig = {
        Type = "oneshot";
        ExecCondition = "+${pkgs.systemd}/bin/systemctl is-active --quiet syncthing.service";
        ExecStartPre = pkgs.writeShellScript "wait-for-syncthing" ''
          exec ${pkgs.curl}/bin/curl \
            --fail --silent --show-error \
            --connect-timeout 2 --max-time 5 \
            --retry 30 --retry-delay 2 --retry-connrefused --retry-all-errors \
            http://127.0.0.1:${toString syncthingGuiPort}/rest/noauth/health
        '';
        ExecStart = "${nasControl}/bin/nas-operation-run --action syncthing-sync --class identity --class runtime -- ${nasIdentitySync}/bin/nas-identity-sync sync-syncthing";
        # Unlike daemon services, oneshot units treat the protected target's
        # normal SIGTERM stop as failure unless it is explicitly accepted.
        SuccessExitStatus = [ "SIGTERM" ];
        RestartForceExitStatus = [ 75 ];
        RestartSec = "5s";
      } // reconcilerSandbox // {
        ReadWritePaths = [
          "/run/nas-operations"
          "/var/lib/nas-identity-sync"
          # The receive folder of each user, and the personal share around it.
          # Missing until the share root is prepared.
          "-${shareRoot}/users"
        ];
        CapabilityBoundingSet = [
          # The shares belong to copyparty, and an administrator may have
          # created the lock file.
          "CAP_DAC_OVERRIDE"
          # A new folder gets its owner, its group and the setgid bit, which
          # RestrictSUIDSGID would refuse.
          "CAP_CHOWN"
          "CAP_FOWNER"
          "CAP_FSETID"
          # A child reads the API key as the syncthing account, and is killed
          # when it hangs.
          "CAP_SETUID"
          "CAP_SETGID"
          "CAP_KILL"
        ];
      };
    };

    nas-caddy-ca-export = {
      description = "Export Caddy internal CA for applications that sign users in";
      onFailure = failureAlert;
      wantedBy = lib.mkOverride 90 [ ];
      partOf = [ "nas-protected-services.target" "caddy.service" ];
      # An apply can start Vaultwarden before Caddy runs, so only the persisted
      # CA file can gate this export.
      before = [ "vaultwarden.service" ];
      unitConfig.ConditionPathExists = "${secretRoot}/ready";
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        RuntimeDirectory = "nas-caddy-ca";
        RuntimeDirectoryMode = "0755";
        ExecStart = pkgs.writeShellScript "nas-caddy-ca-export" ''
          set -euo pipefail
          for attempt in $(${pkgs.coreutils}/bin/seq 1 60); do
            if [[ -r ${caddyInternalCaPath} ]]; then
              tmp="$(${pkgs.coreutils}/bin/mktemp ${caddyCaExportDir}/ca-bundle.XXXXXX)"
              ${pkgs.coreutils}/bin/cat ${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt ${caddyInternalCaPath} > "$tmp"
              ${pkgs.coreutils}/bin/install -m 0444 -o root -g root "$tmp" ${caddyCaExportPath}
              ${pkgs.coreutils}/bin/rm -f -- "$tmp"
              exit 0
            fi
            ${pkgs.coreutils}/bin/sleep 1
          done
          echo "Caddy internal CA did not appear at ${caddyInternalCaPath}." >&2
          exit 1
        '';
        NoNewPrivileges = true;
        PrivateTmp = true;
        PrivateDevices = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        UMask = "0033";
      };
    };

    vaultwarden = lib.mkIf cfg.vaultwarden.enable {
      onFailure = failureAlert;
      wantedBy = lib.mkOverride 90 [ ];
      partOf = [ "nas-protected-services.target" "caddy.service" "nas-caddy-ca-export.service" ];
      requires = [ "nas-caddy-ca-export.service" "nas-storage-mount-guard.service" ];
      wants = [ "authentik.service" ];
      after = [ "nas-caddy-ca-export.service" "nas-storage-mount-guard.service" "authentik.service" ];
      environment = {
        SSL_CERT_FILE = caddyCaExportPath;
        NIX_SSL_CERT_FILE = caddyCaExportPath;
      };
      unitConfig = {
        ConditionPathExists = "${vaultwardenSecretDir}/environment";
        RequiresMountsFor = [ cfg.storageRoot vaultwardenDataDir ];
        ConditionPathIsMountPoint = cfg.storageRoot;
      };
      serviceConfig.BindReadOnlyPaths = [ caddyCaExportPath ];
    };

    backup-vaultwarden = lib.mkIf cfg.vaultwarden.enable { onFailure = failureAlert; };

    grafana = lib.mkIf (cfg.observability.enable && cfg.observability.grafana.enable) {
      onFailure = failureAlert;
      wantedBy = lib.mkOverride 90 [ "nas-protected-services.target" ];
      partOf = [ "nas-protected-services.target" ];
      unitConfig.ConditionPathExists = [ "${secretRoot}/ready" "${observabilitySecretDir}/grafana-secret-key" ];
      serviceConfig = {
        BindReadOnlyPaths = [ observabilitySecretDir ];
        SupplementaryGroups = [ "nas-observability" ];
      };
    };

    victoriametrics = lib.mkIf cfg.observability.enable {
      onFailure = failureAlert;
      wantedBy = lib.mkOverride 90 [ "nas-protected-services.target" ];
      partOf = [ "nas-protected-services.target" ];
      postStart = lib.mkOverride 90 ''
        ${pkgs.coreutils}/bin/timeout 90s ${pkgs.curl}/bin/curl \
          --fail --silent --show-error \
          --connect-timeout 1 --max-time 2 \
          --retry 90 --retry-delay 1 --retry-connrefused --retry-all-errors \
          http://127.0.0.1:${toString cfg.observability.victoriaMetricsPort}/victoriametrics/ping >/dev/null
      '';
    };

    vmalert-nas = lib.mkIf (cfg.observability.enable && cfg.alerting.enable) {
      onFailure = failureAlert;
      wantedBy = lib.mkOverride 90 [ "nas-protected-services.target" ];
      partOf = [ "nas-protected-services.target" ];
      after = [ "victoriametrics.service" "alertmanager.service" ];
      requires = [ "victoriametrics.service" "alertmanager.service" ];
    };

    ntfy-sh = lib.mkIf cfg.observability.ntfy.enable {
      onFailure = failureAlert;
      wantedBy = lib.mkOverride 90 [ "nas-protected-services.target" ];
      partOf = [ "nas-protected-services.target" ];
      unitConfig.ConditionPathExists = "${observabilitySecretDir}/ntfy-environment";
      # After= includes ExecStartPost; the upstream simple service can start
      # before its HTTP listener is ready for notification delivery.
      postStart = ''
        ${pkgs.coreutils}/bin/timeout --signal=TERM --kill-after=2s 15s ${pkgs.curl}/bin/curl \
          --fail --silent --show-error --connect-timeout 1 --max-time 2 \
          --retry 15 --retry-delay 1 --retry-connrefused \
          http://127.0.0.1:${toString cfg.observability.ntfy.port}/v1/health >/dev/null
      '';
    };

    telegraf = lib.mkIf cfg.observability.enable {
      onFailure = failureAlert;
      wantedBy = lib.mkOverride 90 [ "nas-protected-services.target" ];
      partOf = [ "nas-protected-services.target" ];
    };

    podman-nut-webgui = lib.mkIf (cfg.power.ups.enable && cfg.power.ups.web.enable) {
      onFailure = failureAlert;
      wantedBy = lib.mkOverride 90 [ ];
      partOf = [ "nas-protected-services.target" ];
      unitConfig.ConditionPathExists = [ "${secretRoot}/ready" "${powerSecretDir}/nut-webgui-server-key" ];
      serviceConfig = {
        RestartSec = "5s";
        TimeoutStartSec = lib.mkOverride 90 "15min";
        TimeoutStopSec = lib.mkOverride 90 "2min";
      };
    };

    caddy = {
      onFailure = failureAlert;
      wantedBy = lib.mkOverride 90 [ "multi-user.target" ];
      partOf = [ "nas-protected-services.target" ];
      wants = caddyBackendUnits;
      # Caddy must come up before secret activation, and before applications that
      # need its sign-in to start. So it does not require the reconcile, and
      # nas-caddy-select-applications adds their routes after each apply.
      requires = [ "nas-caddy-select.service" ];
      after = caddyBackendUnits ++ [
        "nas-caddy-select.service"
      ];
    };

    sanoid = {
      description = "Take and expire the snapshots of the NAS";
      onFailure = failureAlert;
      after = [ "zfs.target" ];
      # A change of the clock would skip or repeat an hour.
      environment.TZ = "UTC";
      startAt = "hourly";
      serviceConfig = {
        # The snapshot check must wait until the snapshots exist.
        Type = "oneshot";
        ExecStart = "${nasSanoid}/bin/nas-sanoid --cron";
        CacheDirectory = "sanoid";
        RuntimeDirectory = "sanoid";
        CapabilityBoundingSet = [ "CAP_SYS_ADMIN" ];
        LockPersonality = true;
        NoNewPrivileges = true;
        PrivateNetwork = true;
        PrivateTmp = true;
        ProtectControlGroups = true;
        ProtectHome = true;
        ProtectKernelModules = true;
        ProtectSystem = "strict";
        RestrictAddressFamilies = [ "AF_UNIX" ];
        RestrictSUIDSGID = true;
      };
    };
    zfs-scrub.onFailure = failureAlert;
    zpool-trim = lib.mkIf cfg.zfsTrimEnable { onFailure = failureAlert; };

    nas-storage-manual-snapshot = {
      description = "Take an administrator-requested ZFS snapshot";
      after = [ "zfs.target" ];
      wants = [ "zfs.target" ];
      onFailure = failureAlert;
      serviceConfig = {
        Type = "oneshot";
        TimeoutStartSec = "5min";
      };
      # Sanoid takes only the snapshots that are due and never prunes this name.
      script = ''
        ${storageChoice}
        exec ${pkgs.zfs}/bin/zfs snapshot -r \
          "$NAS_STORAGE_VOLUME"@manual-"$(${pkgs.coreutils}/bin/date -u +%Y-%m-%dT%H-%M-%SZ)"
      '';
    };

    nas-storage-manual-scrub = {
      description = "Start an administrator-requested ZFS scrub";
      after = [ "zfs.target" ];
      wants = [ "zfs.target" ];
      onFailure = failureAlert;
      serviceConfig = {
        Type = "oneshot";
        TimeoutStartSec = "5min";
      };
      script = ''
        ${storageChoice}
        exec ${pkgs.zfs}/bin/zpool scrub "$NAS_STORAGE_POOL"
      '';
    };

    nas-storage-record = {
      description = "Record how the pool of the NAS is built, for a recovery";
      partOf = [ "nas-protected-services.target" ];
      after = [ "nas-storage-mount-guard.service" ];
      onFailure = failureAlert;
      unitConfig.ConditionPathExists = [ "/var/lib/nas-setup/state.json" ];
      serviceConfig = {
        Type = "oneshot";
        ExecStart = "${nasSetup}/bin/nas-setup record-storage";
        ReadWritePaths = [ (dirOf storageChoiceFile) ];
        CapabilityBoundingSet = [ "" ];
        LockPersonality = true;
        NoNewPrivileges = true;
        PrivateNetwork = true;
        PrivateTmp = true;
        ProtectControlGroups = true;
        ProtectHome = true;
        ProtectKernelModules = true;
        ProtectSystem = "strict";
        RestrictAddressFamilies = [ "AF_UNIX" ];
        RestrictSUIDSGID = true;
      };
    };

    nas-storage-pool-health = {
      after = [ "zfs.target" ];
      wants = [ "zfs.target" ];
      description = "Check ZFS pool health with Sanoid";
      serviceConfig = {
        Type = "oneshot";
        ExecStart = pkgs.writeShellScript "nas-storage-pool-health" ''
          set -uo pipefail
          if report="$(${nasSanoid}/bin/nas-sanoid --monitor-health 2>&1)"; then
            printf '%s\n' "$report"
            exit 0
          fi
          printf '%s\n' "$report" >&2
          ${lib.optionalString cfg.alerting.enable ''
            # The report holds sizes and progress. Send it again only when other
            # devices are affected, and once a day until the pool is healthy.
            devices="$(${pkgs.zfs}/bin/zpool status -P \
              | ${pkgs.gawk}/bin/awk '$2 ~ /^(DEGRADED|FAULTED|UNAVAIL|REMOVED|OFFLINE|SUSPENDED)$/ {print $1 ": " $2}')"
            sent="$RUNTIME_DIRECTORY/sent"
            current="$(${pkgs.coreutils}/bin/date +%F) $devices"
            if [[ "$(${pkgs.coreutils}/bin/cat "$sent" 2>/dev/null)" != "$current" ]]; then
              ${nasAlert}/bin/nas-alert 'A ZFS pool needs attention' "$report"$'\n'"$devices" \
                && printf '%s\n' "$current" > "$sent"
            fi
          ''}
          exit 1
        '';
        RuntimeDirectory = "nas-storage-pool-health";
        RuntimeDirectoryPreserve = true;
      };
    };

    nas-storage-capacity-health = {
      after = [ "zfs.target" ];
      wants = [ "zfs.target" ];
      onFailure = failureAlert;
      description = "Check ZFS pool capacity with Sanoid";
      serviceConfig = {
        Type = "oneshot";
        ExecStart = "${nasSanoid}/bin/nas-sanoid --monitor-capacity";
      };
    };

    nas-storage-snapshot-health = {
      # After a time off or locked, the latest snapshots are old. Take the due
      # ones first, so that only a snapshot that cannot be taken is an alert.
      after = [ "zfs.target" "sanoid.service" ];
      wants = [ "zfs.target" "sanoid.service" ];
      onFailure = failureAlert;
      description = "Check ZFS snapshot freshness with Sanoid";
      serviceConfig = {
        Type = "oneshot";
        # Monitor-only Sanoid otherwise permits a five-hour-old snapshot inventory.
        ExecStart = "${nasSanoid}/bin/nas-sanoid --monitor-snapshots --force-update";
      };
    };

    # Finds what no unit reports as failed, such as a backup that never runs.
    nas-doctor = {
      onFailure = failureAlert;
      description = "Check the NAS";
      serviceConfig = {
        Type = "oneshot";
        # The timer catches up a missed run right after the unlock starts.
        ExecStart = "${nasDoctor}/bin/nas-doctor --wait";
        # Warnings are for the reader; only a critical finding sends an alert.
        SuccessExitStatus = 1;
        TimeoutStartSec = "40min";
      };
    };

    "nas-health-alert@" = lib.mkIf cfg.alerting.enable {
      description = "Send a NAS health failure notification for %i";
      # Order after ntfy but never start it: a unit that fails during a protected
      # stop must not restart it over secrets that are being replaced.
      after = [ "ntfy-sh.service" ];
      serviceConfig = {
        Type = "oneshot";
        ExecStart = "${nasAlert}/bin/nas-alert 'NAS health check failed: %i' 'The systemd unit %i failed on ${config.networking.hostName}. Review it in Cockpit or with journalctl -u %i.'";
      };
    };

    nas-alert-test = lib.mkIf cfg.alerting.enable {
      description = "Send a test alert";
      after = [ "ntfy-sh.service" ];
      serviceConfig = {
        Type = "oneshot";
        ExecStart = "${nasAlert}/bin/nas-alert 'Test alert' 'Alerts of ${config.networking.hostName} reach this device.'";
      };
    };

    nas-heartbeat = lib.mkIf (cfg.alerting.heartbeatUrl != null) {
      description = "Tell the outside monitoring service that the NAS works";
      # No alert: the monitoring service reports the missing request itself.
      serviceConfig = {
        Type = "oneshot";
        ExecStart = lib.escapeShellArgs [
          "${pkgs.curl}/bin/curl" "--silent" "--show-error" "--fail" "--output" "/dev/null"
          "--max-time" "20" "--retry" "2" "--user-agent" "nas-heartbeat" cfg.alerting.heartbeatUrl
        ];
        DynamicUser = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        PrivateDevices = true;
        NoNewPrivileges = true;
        CapabilityBoundingSet = [ "" ];
        RestrictAddressFamilies = [ "AF_INET" "AF_INET6" "AF_UNIX" ];
      };
    };

    nas-alert-pending = lib.mkIf (cfg.alerting.enable && cfg.observability.ntfy.enable) {
      description = "Send the alerts that ntfy did not get";
      wantedBy = [ "ntfy-sh.service" ];
      after = [ "ntfy-sh.service" ];
      startLimitIntervalSec = 0;
      unitConfig.ConditionPathExistsGlob = "/var/lib/nas-alert/*.pending";
      serviceConfig = {
        Type = "oneshot";
        ExecStart = "${nasAlert}/bin/nas-alert --flush";
        Restart = "on-failure";
        RestartSec = "1min";
      };
    };

    nas-update-preview = {
      restartIfChanged = false;
      description = "Preview and validate the reviewed NAS configuration update candidate";
      wants = [ "network-online.target" ];
      after = [ "network-online.target" ];
      onFailure = failureAlert;
      serviceConfig = {
        Type = "oneshot";
        ExecStart = "${nasUpdate}/bin/nas-update";
        Environment = [ "NAS_CONFIG_DIR=${cfg.configurationDir}" ];
        WorkingDirectory = cfg.configurationDir;
        TimeoutStartSec = "6h";
        UMask = "0077";
      };
    };

    nas-update-sync = {
      restartIfChanged = false;
      description = "Fast-forward the reviewed NAS configuration";
      wants = [ "network-online.target" ];
      after = [ "network-online.target" ];
      onFailure = failureAlert;
      serviceConfig = {
        Type = "oneshot";
        ExecStart = "${nasUpdate}/bin/nas-update --sync --non-interactive";
        Environment = [ "NAS_CONFIG_DIR=${cfg.configurationDir}" ];
        WorkingDirectory = cfg.configurationDir;
        TimeoutStartSec = "6h";
        TimeoutStopSec = "15min";
        UMask = "0077";
      };
    };

    nas-update-apply = {
      # A new generation must not stop the updater that activates it.
      restartIfChanged = false;
      description = "Apply the reviewed NAS configuration";
      wants = [ "network-online.target" ];
      after = [ "network-online.target" ];
      onFailure = failureAlert;
      serviceConfig = {
        Type = "oneshot";
        ExecStart = "${nasUpdate}/bin/nas-update --apply --non-interactive";
        Environment = [ "NAS_CONFIG_DIR=${cfg.configurationDir}" ];
        WorkingDirectory = cfg.configurationDir;
        TimeoutStartSec = "6h";
        TimeoutStopSec = "15min";
        UMask = "0077";
      };
    };

    nas-auto-update = lib.mkIf (cfg.autoUpdate.enable && cfg.installationReady) {
      restartIfChanged = false;
      description = "Guarded automatic NAS configuration update";
      wants = [ "network-online.target" ];
      after = [ "network-online.target" ];
      onFailure = failureAlert;
      serviceConfig = {
        Type = "oneshot";
        ExecStart = "${nasUpdate}/bin/nas-update --sync --non-interactive${lib.optionalString cfg.autoUpdate.apply " --apply"}";
        Environment = [ "NAS_CONFIG_DIR=${cfg.configurationDir}" ];
        WorkingDirectory = cfg.configurationDir;
        Nice = 10;
        IOSchedulingClass = "idle";
        TimeoutStartSec = "6h";
        TimeoutStopSec = "15min";
        UMask = "0077";
      };
    };
  };
}
