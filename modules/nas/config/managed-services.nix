{ config, lib, pkgs, nasInternal, ... }:

let
  cfg = config.nas;
  storageControlRoot = "${cfg.storageRoot}/nas-control";
  desiredPath = "/var/lib/nas-control/services";
  schemaPath = "/etc/nas-control/managed-services-v3.schema.json";
  platformBasePath = "/etc/nas-control/platform-capabilities.json";
  platformPath = "/run/nas-control/platform-capabilities.json";
  effectivePath = "/run/nas-control/effective.json";
  planPath = "/run/nas-control/plan.json";
  portalPath = "/run/nas-control/portal.json";
  caddyManagedPath = "/run/nas-control/caddy-managed.conf";
  systemdProjectionPath = "/run/nas-control/systemd";
  firewalldProjectionPath = "/run/nas-control/firewalld";
  backupInventoryPath = "/run/nas-control/backup-resources.json";
  resticPathsPath = "/run/nas-control/restic-v2-paths";
  quadletRuntimePath = "/run/containers/systemd";
  vlanParent = cfg.networking.applicationVlanParent;
  authentikOutpostPort = nasInternal.authentikOutpostPort;
  v2Source = nasInternal.v2Source;
  podmanEnabled = lib.attrByPath [ "virtualisation" "podman" "enable" ] false config;
  firewalldEnabled = cfg.networking.enable && cfg.networking.firewall.enable;

  platformCapabilities = {
    schemaVersion = 1;
    capabilities = {
      "network-online" = true;
      "zfs-mounted" = true;
      podman = podmanEnabled;
      firewalld = firewalldEnabled;
      libvirt = cfg.virtualization.enable;
      kvm = cfg.virtualization.enable && nasInternal.isX86_64;
      "gpu-amd" = nasInternal.hasAmdGpu;
      "gpu-intel" = nasInternal.hasIntelGpu;
      "gpu-nvidia" = nasInternal.hasNvidiaGpu;
      "gpu-nvidia-cdi" = nasInternal.hasNvidiaGpu && cfg.hardware.nvidia.containerToolkit;
    };
    inherit (cfg.identity) publicHost authentikPath;
    storagePaths = {
      backupStaging = cfg.backup.stagingPath;
      vmImages = nasInternal.vmStoragePath;
    };
    ports = nasInternal.appliancePorts;
    networks = lib.mapAttrs (_: network: { inherit (network) zone id ssh console; }) nasInternal.overlayNetworks;
  };

  platformProbeArgs = [
    "${nasInternal.nasPrograms}/bin/nas-v2"
    "platform-probe"
    "--base"
    platformBasePath
    "--output"
    platformPath
  ] ++ lib.optionals (nasInternal.hasNvidiaGpu && cfg.hardware.nvidia.containerToolkit) [
    "--nvidia-ctk-bin"
    (lib.getExe' config.hardware.nvidia-container-toolkit.package "nvidia-ctk")
  ];

  seedDesiredState = pkgs.writeShellScript "nas-managed-services-v2-seed" ''
    set -euo pipefail
    ${pkgs.util-linux}/bin/mountpoint -q -- ${lib.escapeShellArg cfg.storageRoot} || {
      echo "Refusing to seed Managed Services V2 outside the mounted ZFS data root" >&2
      exit 1
    }

    ${pkgs.coreutils}/bin/install -d -m 0750 -o root -g nas-operations ${storageControlRoot}
    ${pkgs.coreutils}/bin/install -d -m 0750 -o root -g nas-operations ${storageControlRoot}/apps
  '';
in
{
  config = {
    assertions = [
      {
        assertion = vlanParent == null || cfg.networking.enable;
        message = "nas.networking.applicationVlanParent requires nas.networking.enable so NetworkManager can own the 802.1Q trunk.";
      }
    ];

    systemd.tmpfiles.rules = [
      "L+ /var/lib/nas-control - - - - ${storageControlRoot}"
      "d ${storageControlRoot} 0750 root nas-operations -"
      "d ${storageControlRoot}/apps 0750 root nas-operations -"
      "d /run/nas-control 0755 root root -"
      "d /run/nas-control/generations 0755 root root -"
      # Caddy closes the routes of an application that has a file here.
      "d /run/nas-control/held 0755 root root -"
      # Each application with grants gets one directory below, and only its own.
      "d /run/nas-application-api 0700 root root -"
      "d /run/containers 0755 root root -"
      "d /run/containers/systemd 0755 root root -"
    ];

    environment.etc."nas-control/managed-services-v3.schema.json".source =
      ../../../schemas/managed-services-v3.schema.json;
    environment.etc."nas-control/identity-headers.json".source = ../../../services/nas_policy/identity-headers.json;
    environment.etc."nas-control/proxy-policy.caddy".source = ../../../services/nas_policy/proxy-policy.caddy;
    environment.etc."nas-control/platform-capabilities.json" = {
      mode = "0644";
      text = builtins.toJSON platformCapabilities + "\n";
    };

    services.caddy.extraConfig = lib.mkAfter ''
      import ${caddyManagedPath}
    '';
    services.caddy.virtualHosts = lib.genAttrs nasInternal.siteAddresses (_: {
      extraConfig = lib.mkBefore ''
        import nas_v2_managed_paths
      '';
    });

    systemd.services.nas-managed-services-seed = {
      description = "Seed Managed Services V2 desired state once";
      wantedBy = [ "multi-user.target" ];
      before = [ "nas-managed-services-reconcile.service" ];
      # Never put durable desired state on the boot filesystem beneath an
      # unmounted ZFS root. First-start storage preparation explicitly restarts
      # this seed after mounting the new dataset; on normal boot it runs only
      # when the real data root is already mounted.
      unitConfig.ConditionPathIsMountPoint = cfg.storageRoot;
      wants = [ "nas-storage-mount-guard.service" ];
      after = [ "nas-storage-mount-guard.service" ];
      serviceConfig = {
        Type = "oneshot";
        ExecStart = seedDesiredState;
        RemainAfterExit = true;
        NoNewPrivileges = true;
        PrivateTmp = true;
        ProtectHome = true;
        ProtectSystem = "strict";
        ReadWritePaths = [ "-${storageControlRoot}" "/var/lib/nas-control" ];
      };
    };

    # This unit is intentionally only the finite compile entry point. Native
    # subsystem activation/rollback belongs to managed-services-transactions.
    systemd.services.nas-managed-services-reconcile = {
      description = "Compile and activate Managed Services V2 desired state";
      wantedBy = [ "nas-protected-services.target" ];
      partOf = [ "nas-protected-services.target" ];
      requires = [
        "nas-managed-services-seed.service"
        "nas-storage-mount-guard.service"
        "nas-containers-storage-check.service"
      ] ++ lib.optional firewalldEnabled "firewalld.service";
      after = [
        # An application can ask Authentik for its sign-in while it starts.
        "caddy.service"
        "nas-managed-services-seed.service"
        "nas-storage-mount-guard.service"
        "nas-containers-storage-check.service"
      ] ++ lib.optional firewalldEnabled "firewalld.service"
        ++ lib.optional (nasInternal.hasNvidiaGpu && cfg.hardware.nvidia.containerToolkit)
          "nvidia-container-toolkit-cdi-generator.service";
      wants = [ "caddy.service" ] ++ lib.optional (nasInternal.hasNvidiaGpu && cfg.hardware.nvidia.containerToolkit)
        "nvidia-container-toolkit-cdi-generator.service";
      unitConfig = {
        RequiresMountsFor = [ cfg.storageRoot ];
        AssertPathIsMountPoint = cfg.storageRoot;
        # A skipped mount guard does not block Caddy's Wants. Setup itself must
        # reconcile after activating secrets, before publishing state.json.
        ConditionPathExists = [ "${nasInternal.secretRoot}/ready" ];
      };
      environment = {
        NAS_V2_DESIRED = desiredPath;
        NAS_V2_SCHEMA = schemaPath;
        NAS_V2_PLATFORM = platformPath;
        NAS_V2_EFFECTIVE = effectivePath;
        NAS_V2_PLAN = planPath;
        NAS_V2_PORTAL = portalPath;
        NAS_V2_CADDY = caddyManagedPath;
        NAS_V2_SYSTEMD = systemdProjectionPath;
        NAS_V2_BACKUP_INVENTORY = backupInventoryPath;
        NAS_V2_RESTIC_PATHS = resticPathsPath;
        NAS_V2_FIREWALLD = firewalldProjectionPath;
        NAS_V2_CADDY_BIN = "${config.services.caddy.package}/bin/caddy";
        NAS_V2_IDENTITY_HEADERS = "${v2Source}/nas_policy/identity-headers.json";
        NAS_V2_PROXY_POLICY = "${v2Source}/nas_policy/proxy-policy.caddy";
        NAS_V2_AUTHENTIK_UPSTREAM = "127.0.0.1:${toString authentikOutpostPort}";
        NAS_V2_AUTHENTIK_PATH = cfg.identity.authentikPath;
        NAS_V2_LAN_HOST = nasInternal.siteHost;
        NAS_V2_PUBLIC_HOST = cfg.identity.publicHost;
        NAS_V2_SYSTEMD_ANALYZE_BIN = "${pkgs.systemd}/bin/systemd-analyze";
        NAS_V2_SYSTEMCTL_BIN = "${pkgs.systemd}/bin/systemctl";
        # Generated units name this path. With a store path in them, every release
        # would restart the virtual machines.
        NAS_V2_RUNNER_BIN = "/run/current-system/sw/bin/nas-v2";
        NAS_V2_QUADLET_GENERATOR_BIN = "${pkgs.podman}/lib/systemd/system-generators/podman-system-generator";
        NAS_V2_PODMAN_BIN = "${pkgs.podman}/bin/podman";
        NAS_V2_LAN_ZONE = cfg.networking.firewall.zone;
        NAS_V2_FIREWALLD_ENABLED = if firewalldEnabled then "1" else "0";
        # Sealed generations must stay readable by the account group that
        # imports the managed Caddyfile; follow the configured Caddy group.
        NAS_V2_GENERATION_READER_GROUP = config.services.caddy.group;
      } // lib.optionalAttrs (vlanParent != null) {
        NAS_V2_VLAN_PARENT = vlanParent;
      } // lib.optionalAttrs cfg.virtualization.enable {
        # The unit of a running VM keeps this path, also after an update has
        # removed the libvirt that started it.
        NAS_V2_VIRSH_BIN = "/run/current-system/sw/bin/virsh";
        NAS_V2_VIRT_XML_VALIDATE_BIN = "${pkgs.libvirt}/bin/virt-xml-validate";
      };
      preStart = ''
        ${lib.escapeShellArgs platformProbeArgs}
      '';
      script = ''
        # It only compiles and writes files; what starts applications has its own limit.
        exec ${pkgs.coreutils}/bin/timeout 900 ${nasInternal.nasPrograms}/bin/nas-v2 apply
      '';
      serviceConfig = {
        Type = "oneshot";
        UMask = "0027";
        NoNewPrivileges = true;
        PrivateTmp = true;
        ProtectHome = true;
        ProtectSystem = "strict";
        ReadWritePaths = [
          "-${storageControlRoot}"
          "/var/lib/nas-control"
          "/var/lib/nas-audit"
          "/run/nas-control"
          "/run/systemd/system"
          "${nasInternal.secretRoot}/sign-in"
          quadletRuntimePath
        ] ++ lib.optional firewalldEnabled "/var/lib/nas-firewall";
      };
    };

    # The path of the socket is the proof of who asks: only the container of the
    # application %i gets its directory.
    systemd.sockets."nas-application-api@" = {
      description = "Requests of the application %i for other applications";
      partOf = [ "nas-protected-services.target" ];
      unitConfig.StopWhenUnneeded = true;
      socketConfig = {
        ListenStream = "/run/nas-application-api/%i/applications.sock";
        DirectoryMode = "0755";
        # The users of the container are other users of the host.
        SocketMode = "0666";
        RemoveOnStop = true;
      };
    };
    # Like the updates, it has no file system sandbox: a dataset that it creates
    # would be mounted only inside of it.
    systemd.services."nas-application-api@" = {
      description = "Answers requests of the application %i for other applications";
      partOf = [ "nas-protected-services.target" ];
      unitConfig.ConditionPathExists = [ "${nasInternal.secretRoot}/ready" ];
      environment = nasInternal.storageDefaults // {
        NAS_V2_SYSTEMCTL = "${pkgs.systemd}/bin/systemctl";
        NAS_V2_JOURNALCTL = "${pkgs.systemd}/bin/journalctl";
        NAS_V2_STORAGE_TOOLS = nasInternal.storageToolPath;
      };
      serviceConfig = {
        EnvironmentFile = "-${nasInternal.storageChoiceFile}";
        ExecStart = "${nasInternal.nasPrograms}/bin/nas-v2 application-api %i";
        UMask = "0027";
        NoNewPrivileges = true;
        RestrictAddressFamilies = [ "AF_UNIX" ];
        MemoryMax = "256M";
        TimeoutStopSec = "30s";
      };
    };

    # It has no file system sandbox: the clone of a dataset would be mounted only
    # inside of it.
    systemd.services.nas-application-updates = {
      description = "Look for newer images of the applications and install the automatic ones";
      onFailure = nasInternal.failureAlert;
      # A lock stops the applications too. The apply after the unlock starts them
      # with the data that the desired state names.
      partOf = [ "nas-protected-services.target" ];
      wants = [ "network-online.target" ];
      after = [ "network-online.target" "nas-managed-services-reconcile.service" ];
      unitConfig.ConditionPathExists = [
        "${nasInternal.secretRoot}/ready"
        "/run/nas-control/applied/effective.json"
      ];
      environment = nasInternal.storageDefaults;
      serviceConfig = {
        Type = "oneshot";
        EnvironmentFile = "-${nasInternal.storageChoiceFile}";
        ExecStart = "${nasInternal.nasManagedServicesControl}/bin/nas-managed-services-control check-updates --automatic";
        SuccessExitStatus = [ "SIGTERM" ];
        UMask = "0077";
      };
    };

    # Reconciliation is optional before setup. Caddy cannot require it:
    # managed services may need Caddy's CA before their state is available.
    systemd.services.caddy.wants = [
      "nas-managed-services-reconcile.service"
      "nas-managed-services-authentik-reconcile.service"
    ];
  };
}
