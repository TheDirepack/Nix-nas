{ config, lib, pkgs, nasInternal, ... }:

let
  inherit (nasInternal)
    cockpitPort
    cfg
    copypartyDataDir
    copypartyMountRoot
    copypartyUserConfigDir
    nasAuthentikBlueprints
    nasAlert
    nasCockpitApi
    nasControl
    nasDoctor
    nasIdentitySync
    nasKeepass
    nasManagedSession
    nasPreset
    nasManagedServicesControl
    nasSecrets
    storageChoiceFile
    nasSetup
    nasState
    nasRebuild
    nasUpdate
    nasUpsInitPassword
    nasV2
    nasZfsCreateEncryptedDataset
    nasZfsExportRecoveryKey
    nasZfsLock
    nasZfsMountCheck
    nasZfsUnlock
    syncthingGuiPort
    authentikOutpostPort
    authentikPort
    caddyLoopbackAddress
    vaultwardenPort
  ;
  uidOf = name: toString config.users.users.${name}.uid;
  obs = cfg.observability;
  upsWeb = cfg.power.ups.web;
  caddyUser = config.services.caddy.user;
  # These listeners ask no local client for a credential, or believe what it says
  # about the original request. Only the listed users may connect. Root stays
  # allowed for reconcilers and readiness probes. A service that probes itself
  # lists its own user.
  loopbackClientGuards =
    lib.optional cfg.syncthing.enable {
      port = syncthingGuiPort;
      users = [ caddyUser config.services.syncthing.user ];
    }
    ++ [ { port = authentikOutpostPort; users = [ caddyUser ]; } ]
    # Only the importer and the worker of Authentik send SCIM requests.
    ++ [ { port = nasInternal.scimDoor; users = [ "authentik" ]; } ]
    # Only Caddy asks the proxy-basic outpost for HTTP Basic credentials.
    ++ [ { port = nasInternal.proxyBasicDoor; users = [ caddyUser ]; } ]
    ++ lib.optional cfg.vaultwarden.enable { port = vaultwardenPort; users = [ caddyUser ]; }
    ++ lib.optional obs.enable {
      port = obs.victoriaMetricsPort;
      users = [ caddyUser "telegraf" "victoriametrics" ]
        ++ lib.optional obs.grafana.enable "grafana"
        ++ lib.optional cfg.alerting.enable "vmalert-nas";
    }
    ++ lib.optionals (obs.enable && cfg.alerting.enable) [
      { port = obs.vmalertPort; users = [ ]; }
      { port = obs.alertmanagerPort; users = [ caddyUser "vmalert-nas" ]; }
      { port = obs.alertNtfyBridgePort; users = [ "alertmanager" ]; }
    ]
    ++ lib.optional (cfg.power.ups.enable && upsWeb.enable) { port = upsWeb.port; users = [ caddyUser ]; };
  loopbackGuardRule = guard: ''
    oifname "lo" tcp dport ${toString guard.port} meta skuid != { ${lib.concatStringsSep ", " ([ "0" ] ++ map uidOf guard.users)} } reject with tcp reset
  '';
  # Authentik believes the forwarding headers of this source address alone.
  authentikProxyRule = ''
    oifname "lo" ip saddr ${caddyLoopbackAddress} tcp dport ${toString authentikPort} meta skuid != { 0, ${uidOf caddyUser} } reject with tcp reset
  '';
  # The NUT web interface shares the host network, because upsd listens on
  # loopback only. It may open connections to upsd and to nothing else.
  upsWebNeedsDns = builtins.match "[0-9.]+|[0-9a-fA-F:]+" upsWeb.upsdAddress == null;
  upsWebRules = lib.optionalString (cfg.power.ups.enable && upsWeb.enable) ''
    meta skuid ${uidOf "nut-webgui"} ct state new meta l4proto . th dport != { tcp . ${toString upsWeb.upsdPort}${lib.optionalString upsWebNeedsDns ", udp . 53, tcp . 53"} } reject
  '';
  # Caddy reaches a V2 container on a loopback address that appspec.Publication
  # derives in Go. That address and the container's own skip the sign-in, so no
  # other local user may open them. Listeners stay open: Podman redirects them.
  publicationClients = "{ 0, ${uidOf caddyUser} }";
  publicationRules = ''
    chain publications {
      type filter hook output priority mangle; policy accept;
      ip daddr 127.128.0.0/9 tcp dport 1000 meta skuid != ${publicationClients} reject with tcp reset
    }
    chain containers {
      type filter hook output priority filter; policy accept;
      oifname "nv2*" ct status dnat accept
      oifname "nv2*" meta l4proto tcp ct state new meta skuid != ${publicationClients} reject with tcp reset
    }
  '';
  # firewalld and Netavark both accept every connection that Podman redirects,
  # before they look at the zone or the isolation of a network. A container
  # would reach what other containers publish. A VLAN device comes in through
  # the VRF, and replies are not new.
  publishedPortRules = ''
    chain published-ports {
      type filter hook forward priority filter; policy accept;
      iifname "nv2vrf*" accept
      iifname "nv2*" ct state new ct status dnat drop
      iifname "podman*" ct state new ct status dnat drop
    }
  '';
  copypartyUserSeed = pkgs.writeText "00-local-overrides.conf" ''
    # Mutable seed; edit through /shares/admin/copyparty-config and reload CopyParty.

    # CopyParty serves these volumes below /shares: the volume /users is at the
    # address /shares/users. The names /s, /dav and /admin at the root are taken.

    [/]
      ${copypartyMountRoot}
      accs:
        r: @application.copyparty.files
        A: @nas_admin

    # A user's own volume exists only after CopyParty has seen that user in the
    # group. Until then this volume keeps the read access of / out.
    [/users]
      ${copypartyMountRoot}/users
      accs:
        A: @nas_admin

    [/users/''${u%+application.copyparty.files}]
      ${copypartyMountRoot}/users/''${u}
      accs:
        rwmd.: ''${u}
        A: @nas_admin
      flags:
        shr-who: auth

    [/admin]
      ${copypartyMountRoot}/admin
      accs:
        A: @nas_admin

    [/admin/copyparty-config]
      ${copypartyUserConfigDir}
      accs:
        A: @nas_admin
      flags:
        noidx: .*
        nohtml

  '';

in
{
  config = {
    # The packaged socket would occupy cockpitPort before nas-cockpit-sso can
    # start. The SSO service is the sole Cockpit listener.
    systemd.sockets.cockpit.enable = false;

    services.journald.settings.Journal = {
      Storage = "persistent";
      SystemMaxUse = "2G";
      MaxRetentionSec = "30day";
      Compress = true;
    };
    # The loopback guard protects local authority, not network exposure, so it
    # stays on when the operator disables the NAS firewall.
    networking.nftables.enable = true;
    networking.nftables.tables.nas-loopback-guard = {
      family = "inet";
      content = ''
        chain output {
          type filter hook output priority filter; policy accept;
          ${lib.concatMapStrings loopbackGuardRule loopbackClientGuards}
          ${authentikProxyRule}
          ${upsWebRules}
        }
        ${publicationRules}
        ${publishedPortRules}
      '';
    };

    # Seed mutable upstream configuration only when absent.
    # Per-type ZFS app data (copyparty) lives under cfg.zfsRoot; main partition
    # retains only Caddy, PAM/Cockpit, and ZFS unencrypt.
    systemd.tmpfiles.rules = [
      "d ${copypartyDataDir}/root 0750 copyparty copyparty -"
      # Keep the bind target empty until the ZFS mount guard succeeds.
      "d ${copypartyMountRoot} 2770 copyparty copyparty -"
      "d ${copypartyUserConfigDir} 0770 copyparty copyparty -"
      "C ${copypartyUserConfigDir}/00-local-overrides.conf 0660 copyparty copyparty - ${copypartyUserSeed}"
      "d /var/lib/nas-identity-sync 0700 root root -"
      "d /var/lib/nas-setup 0750 root wheel -"
      "d ${dirOf storageChoiceFile} 0755 root root -"
      # One file per month. Reading one must not keep it, so only its last change counts.
      "d /var/lib/nas-audit 0700 root root m:${toString cfg.auditLog.keepDays}d"
      "d /run/nas-operations 2770 root nas-operations -"
      "d /run/nas-secret-runtime 0711 root root -"
      "L+ /run/nas-secrets - - - - /run/nas-secret-runtime/live"
      "d /run/nas-first-start 0700 root root -"
      "d /run/nas-state 0700 root root -"
      "d /var/log/journal 2755 root systemd-journal -"
      "f /run/lock/nas-secrets.lock 0660 root wheel -"
    ];

    environment.systemPackages = with pkgs; [
      copyparty
      nasControl
      (lib.lowPrio nasKeepass)
      keepassxc
      nasManagedSession
      nasManagedServicesControl
      nasPreset
      nasV2
      nasSecrets
      nasSetup
      nasState
      nasDoctor
      nasIdentitySync
      nasCockpitApi
      nasRebuild
      nasUpdate
      nasZfsMountCheck
      nasZfsUnlock
      nasZfsLock
      nasZfsCreateEncryptedDataset
      nasZfsExportRecoveryKey
      nasUpsInitPassword
      zfs
      sanoid
      smartmontools
      pciutils
      git
      vim
      curl
      jq
      skopeo
    ]
    ++ lib.optional cfg.alerting.enable nasAlert;

    # Of two packages with the same command, the system path takes any one. A
    # program without its wrapper runs without the settings of the NAS.
    system.checks = [
      (pkgs.runCommand "nas-commands-are-unique" { } ''
        twice="$(for package in ${toString (lib.unique (map (package: "${lib.getBin package}")
          (lib.filter (package: (package.meta.priority or lib.meta.defaultPriority) <= lib.meta.defaultPriority)
            config.environment.systemPackages)))}; do
          [[ ! -d "$package/bin" ]] || ls "$package/bin"
        done | grep '^nas-' | sort | uniq -d)"
        [[ -z "$twice" ]] || { echo "Two packages of the system have these commands: $twice" >&2; exit 1; }
        touch "$out"
      '')
    ];

    services.openssh = {
      enable = true;
      settings = {
        PermitRootLogin = "no";
        PasswordAuthentication = false;
        KbdInteractiveAuthentication = false;
        X11Forwarding = false;
        AllowGroups = [ "nas-administrators" ];
      };
    };

    security.sudo.wheelNeedsPassword = true;
    # nas-setup runs parts of its operation through sudo. They find the lock of
    # the operation with this token, which must not be an argument.
    security.sudo.extraConfig = ''
      Defaults:%wheel env_keep += "NAS_OPERATION_COORDINATION_TOKEN"
    '';
    boot.kernel.sysctl = {
      "kernel.yama.ptrace_scope" = 2;
      "kernel.kptr_restrict" = 2;
      "kernel.dmesg_restrict" = 1;
      "fs.protected_fifos" = 2;
      "fs.protected_regular" = 2;
    };

    nix.package = lib.mkDefault pkgs.nix;
    nix.settings = {
      experimental-features = [ "nix-command" "flakes" ];
      auto-optimise-store = true;
    };
    nix.gc = {
      automatic = true;
      dates = "weekly";
      options = "--delete-older-than 30d";
    };
  };
}
