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
    nasKeepassSetup
    nasManagedSession
    nasManagedServicesControl
    nasPreflight
    nasSecrets
    nasSetup
    nasState
    nasUpdate
    nasUpsInitPassword
    nasV2
    nasZfsCreateEncryptedDataset
    nasZfsExportRecoveryKey
    nasZfsLock
    nasZfsMountCheck
    nasZfsUnlock
    syncthingGuiPort
  ;
  uidOf = name: toString config.users.users.${name}.uid;
  # Syncthing's GUI/REST API has no credentials and Grafana's auth proxy trusts
  # identity headers from any 127.0.0.1 client. Only the listed local users may
  # connect; root stays allowed for reconcilers, readiness probes, and the
  # on-demand socket proxy.
  loopbackClientGuards =
    lib.optional cfg.syncthing.enable {
      port = syncthingGuiPort;
      users = [ config.services.caddy.user config.services.syncthing.user ];
    }
    ++ lib.optional (cfg.observability.enable && cfg.observability.grafana.enable) {
      port = cfg.observability.grafana.port;
      users = [ config.services.caddy.user ];
    };
  loopbackGuardRule = guard: ''
    oifname "lo" tcp dport ${toString guard.port} meta skuid != { 0, ${lib.concatMapStringsSep ", " uidOf guard.users} } reject with tcp reset
  '';
  copypartyUserSeed = pkgs.writeText "00-local-overrides.conf" ''
    # Mutable seed; edit through /shares/admin/copyparty-config and reload CopyParty.

    [/shares]
      ${copypartyMountRoot}
      accs:
        r: @application.copyparty.files
        A: @nas_admin

    # A user's own volume exists only after CopyParty has seen that user in the
    # group. Until then this volume keeps the read access of /shares out.
    [/shares/users]
      ${copypartyMountRoot}/users
      accs:
        A: @nas_admin

    [/shares/users/''${u%+application.copyparty.files}]
      ${copypartyMountRoot}/users/''${u}
      accs:
        rwmd.: ''${u}
        A: @nas_admin
      flags:
        shr-who: auth

    [/shares/admin/copyparty-config]
      ${copypartyUserConfigDir}
      accs:
        A: @nas_admin
      flags:
        noidx: .*
        nohtml

    ${lib.optionalString cfg.tftp.enable ''
    [/tftp]
      ${copypartyMountRoot}/tftp
      accs:
        # CopyParty evaluates TFTP as anonymous `*`.
        ${if cfg.tftp.writable then "rw" else "r"}: *
      flags:
        noidx: .*
        nohtml
        no-readme
        no-logues
        chmod_f: 660
        chmod_d: 770
    ''}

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
    networking.nftables.enable = lib.mkIf (cfg.networking.firewall.enable || loopbackClientGuards != [ ]) true;
    networking.nftables.tables.nas-loopback-guard = lib.mkIf (loopbackClientGuards != [ ]) {
      family = "inet";
      content = ''
        chain output {
          type filter hook output priority filter; policy accept;
          ${lib.concatMapStrings loopbackGuardRule loopbackClientGuards}
        }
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
      "d /var/lib/nas-setup 0770 root wheel -"
      "d ${cfg.zfsRoot}/nas-control 0750 root nas-operations -"
      "L+ /var/lib/nas-control - - - - ${cfg.zfsRoot}/nas-control"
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
      nasKeepassSetup
      nasManagedSession
      nasManagedServicesControl
      nasV2
      nasSecrets
      nasSetup
      nasState
      nasDoctor
      nasIdentitySync
      nasCockpitApi
      nasPreflight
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
    ++ lib.optional cfg.alerting.enable nasAlert
    ++ lib.optional cfg.backup.enable restic;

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
