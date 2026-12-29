args:
let
  inherit (args)
    config
    lib
    pkgs
  ;
  cfg = config.nas;
  systemStateVersion = config.system.stateVersion;
  # One browser-facing name: Caddy serves only this host, and every built-in
  # UI is a path under it. A port names an external forward to Caddy's 443.
  siteHost = builtins.head (lib.splitString ":" cfg.identity.publicHost);
  publicPort = lib.removePrefix ":" (lib.removePrefix siteHost cfg.identity.publicHost);
  vaultwardenOIDCPort = if cfg.vaultwarden.enable && publicPort != "" && lib.toInt publicPort != 443
    then lib.toInt publicPort else null;
  # The networks beside the LAN. An ID selects the mark that the zone of a
  # network sets, and the port of Caddy for it (firewallrule.Door).
  overlayNetworks = lib.optionalAttrs (cfg.networking.enable && cfg.networking.firewall.enable)
    (lib.listToAttrs (lib.imap0 (index: name: let
      overlay = cfg.networking.overlays.${name};
      id = index + 2;
    in lib.nameValuePair name {
      inherit id;
      inherit (overlay) interface;
      zone = "nas-net${toString id}";
      door = 1000 + id;
      ssh = lib.elem "ssh" overlay.management;
      console = lib.elem "console" overlay.management;
    }) (lib.attrNames cfg.networking.overlays)));
  signInDoor = 1016;
  # Caddy answers Authentik on this loopback port (appmodel.ScimDoor).
  scimDoor = 1017;
  # The Authentik LDAP outpost answers host services on 127.0.0.1 and isolated
  # containers on 192.0.2.1 (appmodel.LDAPDoor / firewallrule.LDAPDoor).
  ldapDoor = 1018;
  # hangar-buddy listens here for the backups of others, on the VPNs only.
  buddyDoor = 28420;
  # The Authentik proxy outpost for sso: proxy-basic answers Caddy on 127.0.0.1
  # (appmodel.ProxyBasicDoor).
  proxyBasicDoor = 1019;
  # The loopback guard names the user of Authentik by number. Static users of
  # NixOS stop at 326, and the dynamic ones start at 400.
  authentikUid = 399;
  siteAddresses = [ siteHost ] ++ lib.mapAttrsToList (_: network: "${siteHost}:${toString network.door}") overlayNetworks;
  siteOrigin = "https://${cfg.identity.publicHost}";
  ntfyOrigin = "https://${siteHost}:${toString cfg.observability.ntfy.publicPort}";
  identityAdminGroup = "nas_admin";
  secretRoot = "/run/nas-secret-runtime/live";
  authentikSecretDir = "${secretRoot}/authentik";
  authentikEnvironmentFile = "${authentikSecretDir}/environment";
  authentikRuntimeEnvironmentFile = "/run/nas-authentik/environment";
  authentikRuntimeApiTokenFile = "/run/nas-authentik/api-token";
  authentikRuntimeOutpostTokenFile = "/run/nas-authentik/outpost-token";
  # Activation links this to the KeePass environment only after setup; first
  # start regenerates the boot environment while KeePass still holds the old one.
  authentikUnlockedEnvironmentFile = "/run/nas-authentik/unlocked-environment";
  authentikApiTokenFile = "${authentikSecretDir}/api-token";
  authentikBootstrapTokenFile = "${authentikSecretDir}/bootstrap-token";
  authentikOutpostTokenFile = "${authentikSecretDir}/outpost-token";
  # This deliberately lives on the boot filesystem. Authentik, PostgreSQL,
  # and KeePass must be available before the ZFS data pool can be unlocked.
  controlPlaneRoot = "/var/lib/nas-control-plane";
  setupAdministrator = "akadmin";
  controlPlaneAuthentikDir = "${controlPlaneRoot}/authentik";
  # Root consumes these boot-side credentials. They must not live in the
  # authentik-owned data directory, where that user could swap in symlinks.
  authentikCredentialDir = "${controlPlaneRoot}/authentik-credentials";
  controlPlanePostgresqlDir = "${controlPlaneRoot}/postgresql";
  controlPlaneSecretsDir = "${controlPlaneRoot}/nas-secrets";
  # Stable compatibility paths always resolve to the boot-side control plane.
  authentikDataDir = "/var/lib/authentik";
  copypartyDataDir = "${cfg.storageRoot}/copyparty";
  copypartyUserConfigDir = "${copypartyDataDir}/user.d";
  postgresqlDataDir = "/var/lib/postgresql";
  vaultwardenStateDirectory =
    if lib.versionOlder systemStateVersion "24.11" then "bitwarden_rs" else "vaultwarden";
  vaultwardenDataDir = "${cfg.storageRoot}/${vaultwardenStateDirectory}";
  vaultwardenBackupDir = "/run/nas-vaultwarden-backup";

  # Core appliance integration constants. Managed Services V2 owns the
  # service/route model; Authentik and Cockpit are platform substrate.
  # Forward-auth and Authentik's own outpost connection trust whatever answers
  # on these loopback ports. Ports below 1024 need CAP_NET_BIND_SERVICE, so an
  # unprivileged local process cannot squat them while Authentik restarts.
  authentikPort = 1021;
  authentikOutpostPort = cfg.identity.authentikOutpostPort;
  authentikOutpostPath = "/outpost.goauthentik.io/auth/caddy";
  # Caddy connects to Authentik from this address, which the loopback guard
  # keeps from every other local user. Authentik trusts no other proxy.
  caddyLoopbackAddress = "127.0.0.2";
  cockpitPort = 9092;

  v2Ports = import ./v2-ports.nix { inherit lib config; };
  inherit (v2Ports) syncthingGuiPort syncthingSyncPort syncthingDiscoveryPort vaultwardenPort nutUpsdPort;

  vaultwardenSecretDir = "${secretRoot}/vaultwarden";
  storageSecretDir = "${secretRoot}/storage";
  observabilitySecretDir = "${secretRoot}/observability";
  powerSecretDir = "${secretRoot}/power";
  storageKeyPath = "${storageSecretDir}/key";
  zfsKeyFingerprintProperty = "org.nixos:keystore-sha256";
  caddyAdminAddress = "unix//run/caddy/admin.sock";
  caddyInternalCaPath = "/var/lib/caddy/.local/share/caddy/pki/authorities/local/root.crt";
  caddyCaExportDir = "/run/nas-caddy-ca";
  caddyCaExportPath = "${caddyCaExportDir}/ca-bundle.crt";
  shareRoot = "${cfg.storageRoot}/shares";
  copypartyMountRoot = "${copypartyDataDir}/shares";
  tftpMountRoot = "${copypartyMountRoot}/tftp";
  vmStoragePath = if cfg.virtualization.storagePath != "" then cfg.virtualization.storagePath else "${cfg.storageRoot}/virtual-machines";
  upsUsesLocalDriver = lib.elem cfg.power.ups.mode [ "standalone" "netserver" ];
  upsMonitorSystem =
    if cfg.power.ups.monitorSystem != "" then cfg.power.ups.monitorSystem
    else if upsUsesLocalDriver then "${cfg.power.ups.name}@localhost"
    else cfg.power.ups.name;
  syncthingDataDir = "${cfg.storageRoot}/syncthing";
  syncthingConfigDir = "${syncthingDataDir}/.config/syncthing";
  hostSystem = pkgs.stdenv.hostPlatform.system;
  isX86_64 = hostSystem == "x86_64-linux";
  supportedHostSystems = [ "x86_64-linux" ];
  cloudSyncUnit = name: "nas-cloud-sync-${name}";
  failureAlert = lib.optional cfg.alerting.enable "nas-health-alert@%n.service";
  bootLoaderConfigured = config.boot.loader.systemd-boot.enable || config.boot.loader.grub.enable;
  rootFilesystem = lib.attrByPath [ "/" ] null config.fileSystems;
  rootFilesystemConfigured = rootFilesystem != null && (rootFilesystem.device or "") != "";

  # These are host/request-routing substrate that Caddy may require directly.
  # Application backends whose lifecycle is managed by V2 must not appear here:
  # the finite V2 reconcile transaction starts/stops those from the desired state.
  caddyBackendUnits = [
    "authentik.service"
    "authentik-worker.service"
    "nas-cockpit-sso.service"
    "nas-cockpit-gate.service"
  ];

  # Secret activation owns only host/security substrate. In particular, do not
  # add V2-managed application services or V2 jobs here: Requires= on this
  # target would bypass their mutable desired lifecycle state.
  protectedServiceUnits = [
    "nas-storage-unlock.service"
    "nas-storage-mount-guard.service"
    "postgresql.service"
    "authentik-migrate.service"
    "authentik-worker.service"
    "authentik.service"
    "caddy.service"
  ];

  observabilityUidCollisions = lib.attrNames (lib.filterAttrs
    (name: user: name != "nas-observability" && (user.uid or null) == cfg.observability.serviceUid)
    config.users.users);
  observabilityGidCollisions = lib.attrNames (lib.filterAttrs
    (name: group: name != "nas-observability" && (group.gid or null) == cfg.observability.serviceGid)
    config.users.groups);
  managementPorts =
    lib.optional cfg.observability.enable cfg.observability.victoriaMetricsPort
    ++ lib.optional (cfg.observability.enable && cfg.alerting.enable) cfg.observability.vmalertPort
    ++ lib.optional (cfg.observability.enable && cfg.alerting.enable) cfg.observability.alertmanagerPort
    ++ lib.optional (cfg.observability.enable && cfg.alerting.enable && cfg.observability.ntfy.enable) cfg.observability.alertNtfyBridgePort
    ++ lib.optional (cfg.observability.ntfy.enable) cfg.observability.ntfy.port
    ++ lib.optional (cfg.power.ups.enable && cfg.power.ups.web.enable) cfg.power.ups.web.port
    ++ lib.optional (cfg.power.ups.enable && cfg.power.ups.mode == "standalone") nutUpsdPort;
  loopbackServicePorts = [
    authentikPort
    cockpitPort
  ]
  ++ [ authentikOutpostPort ]
  ++ lib.optional cfg.syncthing.enable syncthingGuiPort
  ++ lib.optional cfg.vaultwarden.enable vaultwardenPort
  ++ managementPorts;

  # What setup chose about the pool. The choice is no Nix setting, so that it
  # needs no rebuild; nas-setup checks and writes it (go/internal/nassetup/choice.go).
  storageChoiceFile = "/var/lib/nas-storage/choice.env";
  # Binaries of the storage backends for commands that resolve pinned tools
  # instead of using the ambient PATH.
  storageToolPath = lib.makeBinPath [ pkgs.zfs pkgs.btrfs-progs pkgs.cryptsetup pkgs.util-linux ];
  # Before setup, these are what it proposes.
  storageDefaults = {
    NAS_STORAGE_BACKEND = "zfs";
    NAS_STORAGE_POOL = "tank";
    NAS_STORAGE_VOLUME = "tank/nas";
    NAS_STORAGE_CIPHER = "aes-256-gcm";
  };
  storageChoice = ''
    ${lib.toShellVars storageDefaults}
    if [[ -e ${storageChoiceFile} ]]; then
      # shellcheck source=/dev/null
      . ${storageChoiceFile}
    fi
    export ${lib.concatStringsSep " " (lib.attrNames storageDefaults)}
  '';

  # What the configuration opens on the LAN beside SSH, HTTPS and mDNS.
  optionalLanPorts = lib.optional (cfg.power.ups.enable && cfg.power.ups.mode == "netserver")
    { service = "nut"; protocol = "tcp"; port = v2Ports.nutUpsdPort; }
  ++ lib.optional cfg.observability.ntfy.enable
    { service = "ntfy"; protocol = "tcp"; port = cfg.observability.ntfy.publicPort; };
  # Every port of the appliance that the configuration decides. V2 keeps
  # applications off them. tests/nixos/options.nix finds a port option that is
  # missing here.
  appliancePorts = optionalLanPorts
  ++ map (port: { service = "another service"; protocol = "tcp"; inherit port; }) loopbackServicePorts
  # Isolated containers reach Authentik on the public port through their firewall.
  # Native Vaultwarden listens on this port on loopback when HTTPS is forwarded.
  ++ lib.optional (publicPort != "") {
    service = if vaultwardenOIDCPort == null then "the public address" else "Vaultwarden OIDC";
    protocol = "tcp";
    port = lib.toInt publicPort;
  }
  # Caddy also listens there for HTTP/3.
  ++ lib.optional cfg.observability.ntfy.enable
    { service = "ntfy"; protocol = "udp"; port = cfg.observability.ntfy.publicPort; }
  ++ lib.optional cfg.backup.enable { service = "Buddy Backup"; protocol = "tcp"; port = buddyDoor; }
  ++ map (port: { service = "SSH"; protocol = "tcp"; inherit port; }) config.services.openssh.ports;

  # nas-lan-management keeps the file "closed" here while the administration is
  # closed on the LAN. Must match go/internal/lanmanagement.
  lanManagementRuntime = "/run/nas-lan-management";
  oldVersionsSocket = "/run/nas-old-versions/http.sock";
  gpuVendors = cfg.hardware.gpuVendors;
  hasIntelGpu = lib.elem "intel" gpuVendors;
  hasAmdGpu = lib.elem "amd" gpuVendors;
  hasNvidiaGpu = lib.elem "nvidia" gpuVendors;

in
{
  inherit
    cfg systemStateVersion siteHost siteAddresses signInDoor vaultwardenOIDCPort scimDoor ldapDoor proxyBasicDoor buddyDoor authentikUid optionalLanPorts appliancePorts overlayNetworks siteOrigin ntfyOrigin identityAdminGroup secretRoot authentikSecretDir authentikEnvironmentFile
    authentikRuntimeEnvironmentFile authentikRuntimeApiTokenFile authentikRuntimeOutpostTokenFile
    authentikUnlockedEnvironmentFile
    authentikApiTokenFile authentikBootstrapTokenFile authentikOutpostTokenFile copypartyUserConfigDir copypartyDataDir
    authentikPort cockpitPort syncthingGuiPort syncthingSyncPort syncthingDiscoveryPort vaultwardenPort nutUpsdPort
    authentikOutpostPort authentikOutpostPath caddyLoopbackAddress
    controlPlaneRoot controlPlaneAuthentikDir authentikCredentialDir controlPlanePostgresqlDir controlPlaneSecretsDir
    setupAdministrator
    authentikDataDir postgresqlDataDir vaultwardenDataDir vaultwardenStateDirectory
    vaultwardenSecretDir storageSecretDir observabilitySecretDir powerSecretDir
    storageKeyPath zfsKeyFingerprintProperty vaultwardenBackupDir caddyInternalCaPath caddyAdminAddress
    caddyCaExportDir caddyCaExportPath
    shareRoot copypartyMountRoot tftpMountRoot
    vmStoragePath upsUsesLocalDriver upsMonitorSystem syncthingDataDir syncthingConfigDir
    lanManagementRuntime oldVersionsSocket
    storageChoice storageChoiceFile storageDefaults storageToolPath
    hostSystem isX86_64 supportedHostSystems failureAlert cloudSyncUnit
    bootLoaderConfigured rootFilesystemConfigured caddyBackendUnits protectedServiceUnits
    observabilityUidCollisions observabilityGidCollisions managementPorts
    gpuVendors hasIntelGpu hasAmdGpu hasNvidiaGpu
  ;
}
