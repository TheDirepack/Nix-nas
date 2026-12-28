{ config, lib, pkgs, nasInternal, nasInstallationReadyTestFixture, ... }:

let
  inherit (nasInternal)
    bootLoaderConfigured
    cfg
    gpuVendors
    rootFilesystemConfigured
    hasAmdGpu
    hasNvidiaGpu
    hostSystem
    isX86_64
    observabilityGidCollisions
    observabilityUidCollisions
    supportedHostSystems
    vmStoragePath
  ;
  backupPolicy = import ../internal/backup-policy.nix {
    inherit lib;
    requireIndependentCopy = !nasInstallationReadyTestFixture;
  } cfg;
  # HostIDFirst and HostIDLast in go/internal/workloadrule/users.go.
  applicationIds = { first = 889192448; last = 1879048191; };
  overlapsApplications = first: count: first != null && first <= applicationIds.last && first + count - 1 >= applicationIds.first;
  accountsInApplicationIds =
    lib.attrNames (lib.filterAttrs
      (_: user: overlapsApplications user.uid 1
        || lib.any (range: overlapsApplications range.startUid range.count) user.subUidRanges
        || lib.any (range: overlapsApplications range.startGid range.count) user.subGidRanges)
      config.users.users)
    ++ lib.attrNames (lib.filterAttrs (_: group: overlapsApplications group.gid 1) config.users.groups);
  within = dataset: name: name == dataset || lib.hasPrefix "${dataset}/" name;
  inherit (cfg.networking) overlays;
  existingDatasets = lib.mapAttrsToList (_: entry: entry.dataset) cfg.existingDatasets;
  appliancePorts = map (owned: owned.port) nasInternal.appliancePorts;
  # A router can forward the public port to 443, so another service may listen on it.
  listenerPorts = map (owned: owned.port) (lib.filter (owned: owned.protocol == "tcp" && owned.service != "the public address") nasInternal.appliancePorts);
in
{
  config = {
    assertions = backupPolicy.assertions ++ [
      {
        assertion = lib.hasPrefix "/" cfg.zfsRoot && cfg.zfsRoot != "/";
        message = "nas.zfsRoot must be an absolute non-root path.";
      }
      {
        assertion = lib.hasPrefix "/" cfg.configurationDir;
        message = "nas.configurationDir must be an absolute path.";
      }
      {
        assertion = lib.hasPrefix "/" cfg.machineDir;
        message = "nas.machineDir must be an absolute path.";
      }
      {
        assertion = lib.hasPrefix "/" cfg.firstStart.configFile;
        message = "nas.firstStart.configFile must be an absolute path.";
      }
      {
        assertion = cfg.trustedInterfaces == lib.unique cfg.trustedInterfaces;
        message = "nas.trustedInterfaces must not contain duplicate interface names.";
      }
      {
        assertion = !lib.elem "lo" cfg.trustedInterfaces && lib.all (interface: interface != "") cfg.trustedInterfaces;
        message = "nas.trustedInterfaces must contain real non-loopback interface names.";
      }
      {
        assertion = cfg.identity.authentikOutpostPort < 1024;
        message = "nas.identity.authentikOutpostPort must be below 1024 so an unprivileged local process cannot bind it and answer Caddy's forward-auth requests.";
      }
      {
        assertion = !cfg.tftp.enable || cfg.tftp.internalPort >= 1024;
        message = "nas.tftp.internalPort must be unprivileged because CopyParty does not run as root.";
      }
      {
        assertion = !cfg.tftp.enable
          || !(lib.elem cfg.tftp.internalPort ([ 443 5353 ] ++ lib.optionals cfg.syncthing.enable [ nasInternal.syncthingDiscoveryPort nasInternal.syncthingSyncPort ]));
        message = "nas.tftp.internalPort conflicts with HTTPS/HTTP3, mDNS, or an enabled Syncthing UDP port.";
      }
      {
        assertion = !cfg.tftp.enable || cfg.tftp.responsePortStart <= cfg.tftp.responsePortEnd;
        message = "nas.tftp.responsePortStart must not exceed responsePortEnd.";
      }
      {
        assertion = !cfg.tftp.enable || !(cfg.tftp.internalPort >= cfg.tftp.responsePortStart && cfg.tftp.internalPort <= cfg.tftp.responsePortEnd);
        message = "nas.tftp.internalPort must not fall inside the TFTP response-port range.";
      }
      {
        assertion = lib.all (name: builtins.match "[A-Za-z0-9][A-Za-z0-9 _.-]*" name != null && !lib.elem (lib.toLower name) [ "admin" "users" "tftp" "s" "dav" ])
          (lib.attrNames cfg.existingDatasets);
        message = "A name in nas.existingDatasets is one folder of the share tree, starts with a letter or a digit, and is not admin, users, tftp, s or dav.";
      }
      {
        assertion = lib.all (dataset: within cfg.zfsPool dataset && !within cfg.zfsDataset dataset) existingDatasets;
        message = "nas.existingDatasets takes datasets of nas.zfsPool outside nas.zfsDataset.";
      }
      {
        assertion = lib.length (lib.filter (pair: within pair.above pair.below)
          (lib.cartesianProduct { above = existingDatasets; below = existingDatasets; })) == lib.length existingDatasets;
        message = "A dataset in nas.existingDatasets is listed twice or lies below another one, which already shows it.";
      }
      {
        assertion = cfg.zfsPool != "" && lib.hasPrefix "${cfg.zfsPool}/" cfg.zfsDataset;
        message = "nas.zfsDataset must be a child dataset of nas.zfsPool, such as tank/nas.";
      }
      {
        assertion = !cfg.virtualization.enable || lib.hasPrefix "${cfg.zfsRoot}/" vmStoragePath;
        message = "The virtual-machine storage path must be a child of nas.zfsRoot so the ZFS mount guard and encryption lifecycle remain authoritative.";
      }
      {
        assertion = !cfg.power.ups.enable || lib.hasPrefix "/" cfg.power.ups.passwordFile;
        message = "nas.power.ups.passwordFile must be an absolute boot-available path.";
      }
      {
        assertion = !cfg.power.ups.enable || cfg.power.ups.mode != "netclient" || cfg.power.ups.monitorSystem != "";
        message = "NUT netclient mode requires nas.power.ups.monitorSystem.";
      }
      {
        assertion = !cfg.power.ups.enable || cfg.power.ups.mode == "netclient" || cfg.power.ups.driver != "";
        message = "Local NUT modes require a non-empty UPS driver.";
      }
      {
        assertion = !cfg.power.ups.enable || cfg.power.ups.mode != "netserver" || cfg.power.ups.serverListenAddresses != [ ];
        message = "NUT netserver mode requires at least one upsd listen address.";
      }
      {
        assertion = !cfg.power.ups.enable || !cfg.power.ups.web.enable || cfg.power.ups.web.upsdAddress != "";
        message = "NUT Web GUI requires a non-empty upsd address.";
      }
      {
        assertion = !cfg.networking.firewall.enable || cfg.networking.enable;
        message = "nas.networking.firewall.enable requires nas.networking.enable.";
      }
      {
        assertion = !cfg.observability.enable || cfg.observability.serviceUid >= 100 && cfg.observability.serviceUid < 1000;
        message = "nas.observability.serviceUid must be a system UID between 100 and 999.";
      }
      {
        assertion = accountsInApplicationIds == [ ];
        message = "User and group IDs from ${toString applicationIds.first} to ${toString applicationIds.last} belong to the containers of applications. Change the IDs of: ${lib.concatStringsSep ", " accountsInApplicationIds}.";
      }
      {
        assertion = !cfg.observability.enable || observabilityUidCollisions == [ ];
        message = "nas.observability.serviceUid collides with another declared account: ${lib.concatStringsSep ", " observabilityUidCollisions}.";
      }
      {
        assertion = !cfg.observability.enable || cfg.observability.serviceGid >= 100 && cfg.observability.serviceGid < 1000;
        message = "nas.observability.serviceGid must be a system GID between 100 and 999.";
      }
      {
        assertion = !cfg.observability.enable || observabilityGidCollisions == [ ];
        message = "nas.observability.serviceGid collides with another declared group: ${lib.concatStringsSep ", " observabilityGidCollisions}.";
      }
      {
        assertion = !cfg.observability.ntfy.enable
          || !(lib.elem cfg.observability.ntfy.publicPort ([ 22 80 443 ]
            ++ lib.optional cfg.syncthing.enable nasInternal.syncthingSyncPort));
        message = "nas.observability.ntfy.publicPort is used by SSH, HTTPS or Syncthing.";
      }
      {
        assertion = lib.all (port: port < 1000 || port > nasInternal.proxyBasicDoor) (appliancePorts
          ++ lib.optionals cfg.tftp.enable [ cfg.tftp.port cfg.tftp.internalPort ])
          && (!cfg.tftp.enable || cfg.tftp.responsePortStart > nasInternal.proxyBasicDoor || cfg.tftp.responsePortEnd < 1000);
        message = "Caddy and the V2 sign-in doors use the ports 1000 to ${toString nasInternal.proxyBasicDoor}; no other service of the NAS may have one of them.";
      }
      {
        assertion = overlays == { } || (cfg.networking.enable && cfg.networking.firewall.enable);
        message = "nas.networking.overlays needs nas.networking.firewall.enable, which keeps the applications apart from these networks.";
      }
      {
        assertion = lib.length (lib.attrNames overlays) <= 14
          && lib.all (name: name != "lan" && builtins.match "[a-z][a-z0-9-]{0,63}" name != null) (lib.attrNames overlays);
        message = "nas.networking.overlays holds at most 14 networks with names such as vpn; lan is the name of the local network.";
      }
      {
        assertion = let interfaces = lib.mapAttrsToList (_: overlay: overlay.interface) overlays; in
          interfaces == lib.unique interfaces && lib.intersectLists interfaces ([ "lo" ] ++ cfg.trustedInterfaces) == [ ];
        message = "Each of nas.networking.overlays needs an interface of its own, which is neither lo nor one of nas.trustedInterfaces.";
      }
      {
        assertion = builtins.match "nas-net[0-9]+" cfg.networking.firewall.zone == null;
        message = "nas.networking.firewall.zone may not be nas-net and a number, which are the zones of nas.networking.overlays.";
      }
      {
        assertion = builtins.stringLength cfg.networking.firewall.zone <= 17;
        message = "nas.networking.firewall.zone may have at most 17 characters; firewalld refuses longer names.";
      }
      {
        assertion = listenerPorts == lib.unique listenerPorts;
        message = "Each service of the NAS needs a port of its own; these are taken: ${lib.concatMapStringsSep ", " toString (lib.sort lib.lessThan listenerPorts)}.";
      }
      {
        assertion = cfg.observability.thresholds.filesystemCriticalPercent < cfg.observability.thresholds.filesystemWarningPercent;
        message = "The critical filesystem threshold must be lower than the warning threshold.";
      }
      {
        assertion = lib.elem hostSystem supportedHostSystems;
        message = "This appliance release supports x86_64-linux only; got ${hostSystem}.";
      }
      {
        assertion = cfg.hardware.gpuVendors == lib.unique cfg.hardware.gpuVendors;
        message = "nas.hardware.gpuVendors must not contain duplicate vendors.";
      }
      {
        assertion = !hasNvidiaGpu || isX86_64;
        message = "The standard NVIDIA driver integration in this profile is supported only on x86_64. Use a supported ARM graphics stack or add board-specific NVIDIA modules.";
      }
      {
        assertion = lib.versionAtLeast pkgs.caddy.version "2.11.3";
        message = "Caddy must be version 2.11.3 or newer.";
      }
      {
        # docs/development/dependencies.md says what a new version needs.
        assertion = lib.versions.majorMinor pkgs.authentik.version == "2026.5";
        message = "This release supports Authentik 2026.5; the package set has ${pkgs.authentik.version}.";
      }
      {
        assertion =
          !cfg.vaultwarden.enable
          || lib.versionAtLeast config.services.vaultwarden.package.version "1.36.0";
        message = "Vaultwarden 1.36.0 or newer is required for native OpenID Connect SSO.";
      }
      {
        assertion = !cfg.alerting.enable || (cfg.observability.enable && cfg.observability.ntfy.enable);
        message = "nas.alerting.enable requires both nas.observability.enable and nas.observability.ntfy.enable.";
      }
      {
        assertion = lib.hasPrefix "/" cfg.secrets.keepassDatabase;
        message = "nas.secrets.keepassDatabase must be an absolute path.";
      }
      {
        assertion = cfg.secrets.keepassKeyFile == null || lib.hasPrefix "/" cfg.secrets.keepassKeyFile;
        message = "nas.secrets.keepassKeyFile must be null or an absolute path.";
      }
      {
        assertion = !cfg.backup.enable || (lib.hasPrefix "/" cfg.backup.stagingPath && !lib.hasPrefix "/run/" cfg.backup.stagingPath);
        message = "nas.backup.stagingPath must be an absolute disk-backed path outside /run.";
      }
      {
        assertion = !cfg.backup.enable || !cfg.backup.restoreVerification.enable
          || (lib.hasPrefix "/" cfg.backup.restoreVerification.targetPath
            && !lib.hasPrefix "/run/" cfg.backup.restoreVerification.targetPath
            && cfg.backup.restoreVerification.targetPath != cfg.backup.stagingPath);
        message = "Backup restore verification requires a distinct absolute disk-backed target outside /run.";
      }
      {
        assertion =
          !cfg.zfsReplication.enable
          || (cfg.zfsReplication.target != ""
            # A colon before the first slash marks a remote host.
            && (builtins.match "[^/]*:.*" cfg.zfsReplication.target != null
              || builtins.head (lib.splitString "/" cfg.zfsReplication.target) != cfg.zfsPool)
            && !(lib.hasPrefix "-" cfg.zfsReplication.target)
            && builtins.match "^[^[:space:]]+$" cfg.zfsReplication.target != null);
        message = "nas.zfsReplication.enable requires a destination on another host or in another pool than nas.zfsPool, without whitespace or a leading dash.";
      }
      {
        assertion = lib.all (argument: argument != "" && !(lib.hasInfix "\n" argument)) cfg.zfsReplication.extraArgs;
        message = "nas.zfsReplication.extraArgs may not contain empty strings or newlines.";
      }
      {
        assertion =
          cfg.update.externalProbeCommand == [ ]
          || (lib.hasPrefix "/" (builtins.head cfg.update.externalProbeCommand)
            && lib.all (argument: argument != "") cfg.update.externalProbeCommand);
        message = "nas.update.externalProbeCommand must start with an absolute executable path and may not contain empty arguments.";
      }
      {
        assertion = !(cfg.autoUpdate.enable && cfg.autoUpdate.apply) || cfg.update.externalProbeCommand != [ ];
        message = "nas.autoUpdate.apply requires nas.update.externalProbeCommand; unattended activation cannot persist without an independent management probe.";
      }
      {
        assertion = !(cfg.autoUpdate.enable && cfg.autoUpdate.apply) || cfg.update.allowedSigners != [ ];
        message = "nas.autoUpdate.apply requires nas.update.allowedSigners; otherwise everyone who can push to the upstream branch controls this appliance.";
      }
      {
        assertion = !cfg.installationReady || cfg.trustedInterfaces != [ ];
        message = "Set nas.trustedInterfaces to the actual LAN interface before installation.";
      }
      {
        assertion =
          !cfg.installationReady
          || (builtins.match "^[0-9a-fA-F]{8}$" config.networking.hostId != null
            && config.networking.hostId != "00000000"
            && config.networking.hostId != "8425e349"
            && config.networking.hostId != "4b327644");
        message = "networking.hostId must be a unique stable eight-hex-digit value.";
      }
      {
        assertion = !cfg.installationReady || nasInstallationReadyTestFixture || rootFilesystemConfigured;
        message = "Declare the actual root filesystem before installation; the evaluated configuration has no root filesystem entry.";
      }
      {
        assertion = !cfg.installationReady || bootLoaderConfigured;
        message = "Configure and verify a boot loader in /etc/nixos/machine/local.nix before installation (systemd-boot for UEFI or GRUB where appropriate).";
      }
      {
        assertion = !cfg.installationReady || nasInstallationReadyTestFixture || cfg.zfsImportAtBoot;
        message = "Enable nas.zfsImportAtBoot only after the pool and child dataset have been created and verified.";
      }
    ];
    warnings =
      lib.optional (cfg.installationReady && !(cfg.observability.enable && cfg.alerting.enable))
        "NAS alerting is disabled; disk, pool, snapshot, update, and service failures will only appear in Cockpit/journald."
      ++ lib.optional (cfg.installationReady && !cfg.backup.enable)
        "Boot/system recovery backup is disabled. ZFS snapshots do not protect the boot device or appliance configuration."
      ++ lib.optional (cfg.autoUpdate.enable && !cfg.installationReady)
        "nas.autoUpdate.enable has no effect until nas.installationReady is true."
      ++ lib.optional cfg.tftp.writable
        "Writable CopyParty TFTP is unauthenticated. Enable it only temporarily on a tightly trusted provisioning interface."
      ++ lib.optional cfg.zfsEncryption.enable
        "The ZFS encryption key is unlocked interactively from KeePassXC after boot. Keep an off-host KDBX backup and a separately tested recovery copy."
      ++ lib.optional (cfg.power.ups.enable && cfg.power.ups.web.allowControl)
        "NUT Web GUI control actions are enabled. Treat SET, instant commands, and forced shutdown as privileged destructive operations."
      ++ lib.optional (cfg.power.ups.enable && cfg.power.ups.mode == "netserver" && lib.all (address: lib.elem address [ "127.0.0.1" "::1" ]) cfg.power.ups.serverListenAddresses)
        "NUT netserver mode currently listens only on loopback; add the NAS LAN address before expecting remote NUT clients to connect."
      ++ lib.optional cfg.virtualization.enable
        "Virtual machines share CPU, memory, storage, and shutdown time with the NAS. Reserve resources and test UPS-driven guest shutdown before production use."
      ++ lib.optional (cfg.syncthing.enable && cfg.syncthing.internetDiscovery)
        "Syncthing global discovery, relays, and NAT traversal are enabled. Device authentication still applies, but connections are no longer LAN-only."
      ++ lib.optional (cfg.autoUpdate.enable && cfg.autoUpdate.apply)
        "Unattended updates are configured to activate immediately; test manual update and rollback workflows first, and remember that a running-system test cannot validate a newly selected kernel before reboot.";
  };
}
