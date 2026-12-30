{ config, lib, pkgs, nasInternal, ... }:

let
  inherit (nasInternal)
    authentikDataDir
    authentikCredentialDir
    controlPlaneAuthentikDir
    controlPlanePostgresqlDir
    controlPlaneRoot
    controlPlaneSecretsDir
    setupAdministrator
    authentikUnlockedEnvironmentFile
    authentikRuntimeEnvironmentFile
    authentikRuntimeApiTokenFile
    authentikRuntimeOutpostTokenFile
    authentikOutpostTokenFile
    authentikApiTokenFile
    authentikPort
    authentikOutpostPort
    ldapDoor
    proxyBasicDoor
    caddyLoopbackAddress
    nasAuthentikBlueprints
    nasLicenses
    cockpitNasPlugin
    cockpitPort
    cockpitZfsPlugin
    cfg
    copypartyDataDir
    copypartyMountRoot
    copypartyUserConfigDir
    siteHost
    siteOrigin
    nasCockpitApi
    nasPrograms
    nasManagedServicesControl
    nasSecrets
    nasSetup
    postgresqlDataDir
    secretRoot
    syncthingConfigDir
    syncthingDataDir
    syncthingGuiPort
    vaultwardenBackupDir
    vaultwardenDataDir
    vaultwardenPort
    vaultwardenOIDCPort
    vaultwardenSecretDir
    storageChoiceFile
  ;
  authentikConfig = pkgs.formats.yaml { };
  authentikSettings = authentikConfig.generate "authentik.yml" {
    postgresql = {
      host = "/run/postgresql";
      name = "authentik";
      user = "authentik";
    };
    listen = {
      # The worker opens these listeners as well. Only the server gets one.
      http = [ ];
      https = [ ];
      ldap = [ ];
      ldaps = [ ];
      metrics = [ ];
      trusted_proxy_cidrs = [ "${caddyLoopbackAddress}/32" ];
    };
    web.path = cfg.identity.authentikPath;
    storage = {
      backend = "file";
      file.path = "${authentikDataDir}/data";
    };
    # Load the repository-owned NAS blueprint instead of Authentik's immutable
    # package directory, which is not writable by the service.
    blueprints_dir = "${nasAuthentikBlueprints}/share/authentik/blueprints";
    avatars = "initials";
    disable_update_check = true;
    disable_startup_analytics = true;
    error_reporting.enabled = false;
  };
  authentikEnvironment = {
    AUTHENTIK_ENV = "production";
    HOME = authentikDataDir;
  };
  # `ak migrate` runs only the Django migrations. A new database also needs the
  # tables of Authentik's own system migrations, which this module runs first.
  # Only the launcher's environment is needed, so reuse it with another command.
  authentikMigrate = pkgs.runCommand "nas-authentik-migrate" { } ''
    sed 's|^exec .*|exec python -m lifecycle.migrate|' ${pkgs.authentik}/bin/ak >"$out"
    grep -qx 'exec python -m lifecycle.migrate' "$out"
    chmod +x "$out"
  '';
  authentikServiceConfig = {
    User = "authentik";
    Group = "authentik";
    UMask = "0027";
    WorkingDirectory = authentikDataDir;
    # The runtime file carries the boot-scoped key that lets a locked appliance
    # serve sign-in for /unlock. After setup, activation links the KeePass
    # environment here so it is read last and overrides that key, then restarts
    # Authentik; a missing or dangling link is ignored.
    EnvironmentFile = [ authentikRuntimeEnvironmentFile "-${authentikUnlockedEnvironmentFile}" ];
    NoNewPrivileges = true;
    PrivateTmp = true;
    ProtectHome = true;
    ProtectSystem = "strict";
    ReadWritePaths = [ authentikDataDir "/var/lib/authentik" ];
    # `ak` keeps its sockets here, and the worker and the server use the same names.
    TemporaryFileSystem = "/dev/shm:mode=1777";
    Restart = "on-failure";
    RestartSec = "2s";
  };
  # systemd passes the permissioned Unix listener to the service main process.
  # A supervisor shell would make LISTEN_PID refer to the shell, so cockpit-ws
  # would not see the inherited socket and would fall back to binding
  # 0.0.0.0:9090. Starting the binary directly keeps LISTEN_PID correct, and
  # Restart=always still respawns ws (and therefore the local-session bridge).
  cockpitWebService = "${pkgs.cockpit}/libexec/cockpit-ws";
  # When the bridge dies, cockpit-ws keeps running and shows its own password
  # page, which nobody can use here. Ending cockpit-ws lets systemd start both.
  cockpitSharedBridge = pkgs.writeShellScript "nas-cockpit-shared-session" ''
    ${pkgs.cockpit}/bin/cockpit-bridge
    kill -TERM "$PPID"
  '';
  cockpitWebServiceArgs = [
    "--no-tls"
    "--local-session"
    "${cockpitSharedBridge}"
  ];

  authentikOutpostCredentialDir = "/run/nas-authentik-outpost";
  # Runs as root (ExecStartPre=+). Every source is a root-owned file or a link
  # that runtime selection or activation created to one, so these reads cannot
  # be redirected by the authentik user. Tokens never reach an argument vector.
  authentikOutpostPrepare = pkgs.writeShellScript "nas-authentik-outpost-prepare" ''
    set -euo pipefail
    umask 0077
    api="http://127.0.0.1:${toString authentikPort}${cfg.identity.authentikPath}api/v3"
    if [[ -s ${lib.escapeShellArg authentikOutpostTokenFile} ]]; then
      outpost_token="$(${pkgs.coreutils}/bin/cat ${lib.escapeShellArg authentikOutpostTokenFile})"
    elif [[ -s ${lib.escapeShellArg authentikRuntimeOutpostTokenFile} ]]; then
      outpost_token="$(${pkgs.coreutils}/bin/cat ${lib.escapeShellArg authentikRuntimeOutpostTokenFile})"
    else
      token="$(${pkgs.coreutils}/bin/cat ${authentikRuntimeApiTokenFile})"
      outpost="$(printf 'Authorization: Bearer %s\n' "$token" \
        | ${pkgs.curl}/bin/curl --fail --silent --show-error -H @- \
          "$api/outposts/instances/?page_size=100" \
        | ${pkgs.jq}/bin/jq -er '.results[] | select(.managed == "goauthentik.io/outposts/embedded") | .pk')"
      outpost_token="$(printf 'Authorization: Bearer %s\n' "$token" \
        | ${pkgs.curl}/bin/curl --fail --silent --show-error -H @- \
          "$api/core/tokens/ak-outpost-$outpost-api/view_key/" \
        | ${pkgs.jq}/bin/jq -er '.key')"
      unset token
    fi
    # The value becomes one KEY=VALUE line; refuse anything that could add more.
    [[ "$outpost_token" =~ ^[A-Za-z0-9._~-]+$ ]]
    ${pkgs.coreutils}/bin/install -d -m 0700 -o root -g root ${authentikOutpostCredentialDir}
    temporary="$(${pkgs.coreutils}/bin/mktemp ${authentikOutpostCredentialDir}/environment.XXXXXX)"
    printf 'AUTHENTIK_TOKEN=%s\n' "$outpost_token" > "$temporary"
    unset outpost_token
    ${pkgs.coreutils}/bin/mv -f -T -- "$temporary" ${authentikOutpostCredentialDir}/environment
  '';
  # Not in the editable CopyParty files: the options must be able to take the
  # anonymous access back.
  tftpVolume = pkgs.writeText "nas-tftp.conf" ''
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
  '';

in
{
  config = {
    # Cockpit preloads SMART health, which requires the native UDisks2 bus.
    services.udisks2.enable = true;
    services.cockpit = {
      enable = true;
      port = cockpitPort;
      openFirewall = false;
      showBanner = false;
      plugins = [
        pkgs.cockpit-files
        pkgs.cockpit-podman
        cockpitZfsPlugin
        cockpitNasPlugin
      ]
      ++ lib.optional cfg.virtualization.enable pkgs.cockpit-machines
;
      # Caddy's /cockpit route on the appliance site is the only way in.
      allowed-origins = [ siteOrigin ];
      settings.WebService = {
        AllowUnencrypted = false;
        ProtocolHeader = "X-Forwarded-Proto";
        ForwardedForHeader = "X-Forwarded-For";
        UrlRoot = "/cockpit";
        LoginTo = false;
        AllowMultiHost = false;
      };
    };

    systemd.sockets.nas-cockpit-sso = {
      description = "Cockpit root session Unix listener for nas-cockpit-gate";
      wantedBy = [ "sockets.target" ];
      socketConfig = {
        ListenStream = "/run/nas-cockpit-sso/ws.sock";
        SocketUser = "root";
        SocketGroup = "root";
        SocketMode = "0600";
        DirectoryMode = "0755";
        Service = "nas-cockpit-sso.service";
        RemoveOnStop = true;
      };
    };

    # Caddy checks a user when a connection opens. The gate checks again while
    # it is open, so a logout also ends a Cockpit session that is in use.
    systemd.sockets.nas-cockpit-gate = {
      description = "Caddy-only listener of the Cockpit gate";
      wantedBy = [ "sockets.target" ];
      socketConfig = {
        ListenStream = "/run/nas-cockpit-sso/gate.sock";
        SocketUser = "root";
        SocketGroup = config.services.caddy.group;
        SocketMode = "0660";
        DirectoryMode = "0755";
        RemoveOnStop = true;
      };
    };
    systemd.services.nas-cockpit-gate = {
      description = "Re-checks the Authentik sign-in behind every Cockpit connection";
      wantedBy = [ "multi-user.target" ];
      requires = [ "nas-cockpit-gate.socket" ];
      after = [ "nas-cockpit-gate.socket" ];
      serviceConfig = {
        ExecStart = lib.escapeShellArgs [
          "${nasPrograms}/bin/nas-cockpit-gate"
          "--cockpit-socket" "/run/nas-cockpit-sso/ws.sock"
          "--authentik-url" "http://127.0.0.1:${toString authentikPort}${lib.removeSuffix "/" cfg.identity.authentikPath}"
          "--token-file" authentikRuntimeApiTokenFile
        ];
        # The IDs of the confirmed sign-ins, for the audit log.
        RuntimeDirectory = "nas-cockpit-gate";
        RuntimeDirectoryMode = "0700";
        # Root, because the socket behind the gate is a root session and the
        # token belongs to root. It needs no capability for either.
        Restart = "always";
        RestartSec = "2s";
        CapabilityBoundingSet = "";
        LockPersonality = true;
        MemoryDenyWriteExecute = true;
        NoNewPrivileges = true;
        PrivateDevices = true;
        PrivateTmp = true;
        ProtectControlGroups = true;
        ProtectHome = true;
        ProtectKernelModules = true;
        ProtectKernelTunables = true;
        ProtectProc = "invisible";
        ProtectSystem = "strict";
        RestrictAddressFamilies = [ "AF_UNIX" "AF_INET" ];
        RestrictNamespaces = true;
        SocketBindDeny = "any";
        SystemCallArchitectures = "native";
        SystemCallFilter = [ "@system-service" ];
        IPAddressDeny = "any";
        IPAddressAllow = "127.0.0.1";
      };
    };

    users.users.root.linger = true;
    systemd.services.nas-cockpit-sso = {
      description = "Cockpit web service behind the Caddy Authentik gate";
      # The shared superuser bridge resolves every cockpit.spawn() command on
      # this PATH, not the system profile.
      path = [ nasCockpitApi nasManagedServicesControl nasSecrets ];
      wantedBy = [ "multi-user.target" ];
      after = [ "nas-first-start.service" "nas-cockpit-sso.socket" "user@0.service" ];
      # Cockpit is the way to repair a failed first-start preparation, so it
      # waits for that unit but does not depend on its result.
      wants = [ "user@0.service" ]
        ++ lib.optional cfg.firstStart.enable "nas-first-start.service";
      requires = [ "nas-cockpit-sso.socket" ];
      # The shared bridge runs unauthenticated-by-design behind the Caddy
      # Authentik gate; it needs a writable HOME for agent/ssh state.
      environment.HOME = "/var/lib/nas-cockpit-sso";
      # Cockpit pages open the session bus. Without one the bridge crashes at
      # the second attempt, and the browser shows "Disconnected".
      environment.XDG_RUNTIME_DIR = "/run/user/0";
      environment.DBUS_SESSION_BUS_ADDRESS = "unix:path=/run/user/0/bus";
      serviceConfig = {
        Sockets = [ "nas-cockpit-sso.socket" ];
        # Fail closed if Cockpit loses its activation FD: it must never
        # fall back to binding 0.0.0.0:9090 or another TCP listener.
        # This restricts AF_INET/AF_INET6 binds, not the inherited AF_UNIX FD.
        SocketBindDeny = "any";
        ExecStart = lib.concatStringsSep " " ([ cockpitWebService ] ++ cockpitWebServiceArgs);
        # A crashed shared bridge must never degrade into a second login
        # prompt; restarting ws respawns the local session within seconds.
        Restart = "always";
        RestartSec = "2s";
        # No filesystem or address-family sandbox: the superuser bridge, Terminal, Files and
        # service edits inherit it, and a bridge that can start any unit is not
        # contained by one. The Authentik gate is the boundary.
        StateDirectory = "nas-cockpit-sso";
        StateDirectoryMode = "0700";
      };
    };
    systemd.services.nas-setup-api = {
      description = "Unix-socket first-start setup API for the Caddy-served setup wizard";
      wantedBy = [ "multi-user.target" ];
      # The wizard submits through this API before secrets exist, so the unit
      # must not wait for the protected stack. After the first successful
      # setup the persisted state makes the wizard and its API unnecessary;
      # keep the setup utility off the next boot to reduce attack surface.
      after = [ "network.target" ];
      unitConfig.ConditionPathExists = [ "!/var/lib/nas-setup/state.json" ];
      serviceConfig = {
        ExecStart = "${nasCockpitApi}/bin/nas-cockpit-api serve --socket-path /run/nas-setup-api/setup.sock";
        ExecStartPre = "${pkgs.coreutils}/bin/install -d -m 0750 -o root -g ${config.services.caddy.group} /run/nas-setup-api";
        Restart = "on-failure";
        RestartSec = "2s";
        NoNewPrivileges = true;
        PrivateTmp = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        RuntimeDirectory = "nas-setup-api";
        RuntimeDirectoryMode = "0750";
        Environment = [
          "NAS_CADDY_USER=${config.services.caddy.user}"
          "NAS_CADDY_GROUP=${config.services.caddy.group}"
        ];
        # Permissioned Unix socket only (no TCP). The directory and socket
        # node admit the Caddy group; the backend also checks the peer, and in each
        # request the code that the screen of the NAS shows.
        RestrictAddressFamilies = [ "AF_UNIX" ];
        # prepare-first-start publishes the reviewable plan status for the
        # wizard from this unit. Submission additionally performs the shared
        # operation admission check and stages private worker inputs in /run.
        ReadWritePaths = [
          "/var/lib/nas-setup"
          (dirOf storageChoiceFile)
          "/var/lib/nas-first-start"
          "/var/lib/nas-audit"
          "/run/nas-operations"
          "/run/nas-first-start"
          "/run/nas-setup-api"
        ];
      };
    };

    systemd.services.nas-authentik-proxy-outpost = {
      description = "Dedicated Authentik proxy outpost";
      # Stopping Authentik with the protected target stops this outpost; the
      # target must pull it back, including after a secret-activation rollback.
      wantedBy = [ "multi-user.target" "nas-protected-services.target" ];
      requires = [ "authentik.service" ];
      after = [ "authentik.service" ];
      # Locked boot has only the boot-side outpost token; the API token
      # resolves through KeePass after activation.
      unitConfig.ConditionPathExists = [
        "|${authentikOutpostTokenFile}"
        "|${authentikRuntimeOutpostTokenFile}"
        "|${authentikRuntimeApiTokenFile}"
      ];
      environment = {
        AUTHENTIK_HOST = "http://127.0.0.1:${toString authentikPort}${cfg.identity.authentikPath}";
        AUTHENTIK_HOST_BROWSER = "https://${cfg.identity.publicHost}${cfg.identity.authentikPath}";
        AUTHENTIK_INSECURE = "true";
        AUTHENTIK_LISTEN__HTTP = "127.0.0.1:${toString authentikOutpostPort}";
      };
      serviceConfig = {
        User = "authentik";
        Group = "authentik";
        # systemd reads this root-only file as root after ExecStartPre has
        # written it; the authentik user never gets file access to the token.
        EnvironmentFile = "-${authentikOutpostCredentialDir}/environment";
        ExecStartPre = [
          "+${authentikOutpostPrepare}"
          # This process holds the identity of the embedded outpost, which
          # redeems sign-in codes only over the server's socket in $TMPDIR.
          "${pkgs.coreutils}/bin/ln -sfn /run/authentik-server/authentik.sock /tmp/authentik.sock"
        ];
        ExecStart = "${pkgs.authentik-outposts.proxy}/bin/proxy";
        ExecStopPost = "+${pkgs.coreutils}/bin/rm -f -- ${authentikOutpostCredentialDir}/environment";
        AmbientCapabilities = [ "CAP_NET_BIND_SERVICE" ];
        CapabilityBoundingSet = [ "CAP_NET_BIND_SERVICE" ];
        Restart = "on-failure";
        RestartSec = "2s";
        NoNewPrivileges = true;
        PrivateTmp = true;
        ProtectHome = true;
        ProtectSystem = "strict";
        RestrictAddressFamilies = [ "AF_UNIX" "AF_INET" ];
      };
    };

    systemd.services.nas-authentik-ldap-outpost = {
      description = "Authentik LDAP outpost for Managed Services V2 applications";
      partOf = [ "nas-protected-services.target" ];
      requires = [ "authentik.service" ];
      after = [ "authentik.service" ];
      unitConfig.AssertFileNotEmpty = "${secretRoot}/sign-in/outpost-ldap.env";
      environment = {
        AUTHENTIK_HOST = "http://127.0.0.1:${toString authentikPort}${cfg.identity.authentikPath}";
        AUTHENTIK_INSECURE = "true";
        AUTHENTIK_LISTEN__LDAP = "127.0.0.1:${toString ldapDoor}";
        AUTHENTIK_LISTEN__LDAPS = "";
        AUTHENTIK_LISTEN__METRICS = "";
      };
      serviceConfig = {
        User = "authentik";
        Group = "authentik";
        EnvironmentFile = "${secretRoot}/sign-in/outpost-ldap.env";
        ExecStart = "${pkgs.authentik-outposts.ldap}/bin/ldap";
        AmbientCapabilities = [ "CAP_NET_BIND_SERVICE" ];
        CapabilityBoundingSet = [ "CAP_NET_BIND_SERVICE" ];
        Restart = "on-failure";
        RestartSec = "2s";
        NoNewPrivileges = true;
        PrivateTmp = true;
        ProtectHome = true;
        ProtectSystem = "strict";
        RestrictAddressFamilies = [ "AF_UNIX" "AF_INET" ];
        IPAddressDeny = "any";
        IPAddressAllow = "127.0.0.1";
      };
    };

    # Isolated containers reach the LDAP outpost over the internal sign-in
    # bridge (192.0.2.1), never on the LAN. FreeBind lets the socket open before
    # Podman creates the bridge.
    systemd.sockets.nas-authentik-ldap-signin = {
      description = "Sign-in network socket for the Authentik LDAP outpost";
      partOf = [ "nas-protected-services.target" "nas-authentik-ldap-outpost.service" ];
      wantedBy = [ "nas-authentik-ldap-outpost.service" ];
      socketConfig = {
        ListenStream = "192.0.2.1:${toString ldapDoor}";
        FreeBind = true;
      };
    };
    systemd.services.nas-authentik-ldap-signin = {
      description = "Forward isolated container LDAP connections to the Authentik LDAP outpost";
      partOf = [ "nas-protected-services.target" "nas-authentik-ldap-outpost.service" ];
      requires = [ "nas-authentik-ldap-outpost.service" "nas-authentik-ldap-signin.socket" ];
      after = [ "nas-authentik-ldap-outpost.service" "nas-authentik-ldap-signin.socket" ];
      serviceConfig = {
        User = "authentik";
        Group = "authentik";
        ExecStart = "${pkgs.systemd}/lib/systemd/systemd-socket-proxyd 127.0.0.1:${toString ldapDoor}";
        CapabilityBoundingSet = "";
        NoNewPrivileges = true;
        PrivateTmp = true;
        ProtectHome = true;
        ProtectSystem = "strict";
        RestrictAddressFamilies = [ "AF_INET" ];
        IPAddressDeny = "any";
        IPAddressAllow = [ "127.0.0.1" "192.0.2.0/24" ];
      };
    };

    systemd.services.nas-authentik-proxy-basic-outpost = {
      description = "Authentik proxy outpost for Managed Services V2 HTTP Basic sign-in";
      partOf = [ "nas-protected-services.target" ];
      requires = [ "authentik.service" ];
      after = [ "authentik.service" ];
      unitConfig.AssertFileNotEmpty = "${secretRoot}/sign-in/outpost-proxy-basic.env";
      environment = {
        AUTHENTIK_HOST = "http://127.0.0.1:${toString authentikPort}${cfg.identity.authentikPath}";
        AUTHENTIK_HOST_BROWSER = "https://${cfg.identity.publicHost}${cfg.identity.authentikPath}";
        AUTHENTIK_INSECURE = "true";
        AUTHENTIK_LISTEN__HTTP = "127.0.0.1:${toString proxyBasicDoor}";
        AUTHENTIK_LISTEN__HTTPS = "";
        AUTHENTIK_LISTEN__METRICS = "";
      };
      serviceConfig = {
        User = "authentik";
        Group = "authentik";
        EnvironmentFile = "${secretRoot}/sign-in/outpost-proxy-basic.env";
        ExecStart = "${pkgs.authentik-outposts.proxy}/bin/proxy";
        AmbientCapabilities = [ "CAP_NET_BIND_SERVICE" ];
        CapabilityBoundingSet = [ "CAP_NET_BIND_SERVICE" ];
        Restart = "on-failure";
        RestartSec = "2s";
        NoNewPrivileges = true;
        PrivateTmp = true;
        ProtectHome = true;
        ProtectSystem = "strict";
        RestrictAddressFamilies = [ "AF_UNIX" "AF_INET" ];
        IPAddressDeny = "any";
        IPAddressAllow = "127.0.0.1";
      };
    };

    systemd.services.nas-unlock-api = {
      description = "Authentik-gated browser unlock for the KeePassXC secret tree";
      wantedBy = [ "multi-user.target" ];
      after = [ "network.target" ];
      # Activation loads ZFS keys, swaps /run/nas-secret-runtime, and restarts
      # the protected target, so this unit is deliberately not sandboxed beyond
      # what nas-secrets itself tolerates. Its only input is one bounded
      # password line, and Caddy routes it only in the locked configuration.
      path = [ "/run/wrappers" ];
      environment = {
        NAS_SECRETS_BIN = "${nasSecrets}/bin/nas-secrets";
        NAS_SYSTEMCTL = "${pkgs.systemd}/bin/systemctl";
        NAS_SECRET_READY = "${secretRoot}/ready";
        NAS_CADDY_USER = config.services.caddy.user;
        NAS_CADDY_GROUP = config.services.caddy.group;
      };
      serviceConfig = {
        ExecStart = "${nasPrograms}/bin/nas-unlock-api --socket-path /run/nas-unlock/unlock.sock";
        Restart = "on-failure";
        RestartSec = "2s";
        UMask = "0077";
      };
    };

    environment.etc."authentik/config.yml".source = authentikSettings;
    environment.etc."nix-nas/licenses".source = nasLicenses;
    systemd.tmpfiles.rules = [
      # Not a RuntimeDirectory: systemd gives that to the group of the service, and Caddy
      # must always reach the socket, or nobody can unlock the NAS in a browser.
      "d /run/nas-unlock 0750 root ${config.services.caddy.group} -"
      "d ${controlPlaneRoot} 0755 root root -"
      "d ${controlPlaneAuthentikDir} 0750 authentik authentik -"
      "d ${controlPlaneAuthentikDir}/data 0750 authentik authentik -"
      "d ${authentikCredentialDir} 0700 root root -"
      "d ${controlPlanePostgresqlDir} 0700 postgres postgres -"
      "d ${controlPlaneSecretsDir} 0700 root users -"
      "d ${syncthingDataDir} 0700 syncthing copyparty -"
      "d ${syncthingDataDir}/.config 0700 syncthing copyparty -"
      "d ${syncthingConfigDir} 0700 syncthing copyparty -"
      "L+ /var/lib/syncthing - - - - ${syncthingDataDir}"
      "d ${vaultwardenDataDir} 0700 vaultwarden vaultwarden -"
      "L+ /var/lib/${if lib.versionOlder config.system.stateVersion "24.11" then "bitwarden_rs" else "vaultwarden"} - - - - ${vaultwardenDataDir}"
      "d ${copypartyDataDir} 0750 copyparty copyparty -"
      "d ${copypartyDataDir}/shares 2770 copyparty copyparty -"
      "L+ /var/lib/copyparty - - - - ${copypartyDataDir}"
    ];

    services.postgresql = {
      enable = true;
      dataDir = postgresqlDataDir;
      ensureDatabases = [ "authentik" ];
      ensureUsers = [
        {
          name = "authentik";
          ensureDBOwnership = true;
        }
      ];
    };
    systemd.services.authentik-migrate = {
      description = "Migrate the Authentik database";
      # The setup scripts create the database and its owner.
      requires = [ "postgresql-setup.service" "nas-control-plane-prepare.service" ];
      after = [ "postgresql-setup.service" "nas-control-plane-prepare.service" ];
      before = [ "authentik.service" "authentik-worker.service" ];
      unitConfig.RequiresMountsFor = [ ];
      environment = authentikEnvironment;
      serviceConfig = authentikServiceConfig // {
        Type = "oneshot";
        RuntimeDirectory = "authentik-migrate";
        RuntimeDirectoryMode = "0750";
        RemainAfterExit = true;
        Restart = "on-failure";
        ExecStartPre = "${pkgs.coreutils}/bin/mkdir -p ${authentikDataDir}/data";
        ExecStart = authentikMigrate;
        # An interrupted squashed migration leaves a schema that no later run
        # can repair. A stop therefore waits for the migration to finish:
        # SIGCONT does nothing to a running process, and PostgreSQL, ordered
        # before this unit, stops only afterwards.
        KillSignal = "SIGCONT";
        TimeoutStopSec = "15min";
      };
    };
    systemd.services.authentik-worker = {
      description = "Authentik background worker";
      requires = [ "authentik-migrate.service" "nas-control-plane-prepare.service" ];
      after = [ "authentik-migrate.service" "nas-control-plane-prepare.service" ];
      unitConfig.RequiresMountsFor = [ ];
      environment = authentikEnvironment;
      serviceConfig = authentikServiceConfig // {
        RuntimeDirectory = "authentik-worker";
        RuntimeDirectoryMode = "0750";
        ExecStartPre = "${pkgs.coreutils}/bin/mkdir -p ${authentikDataDir}/data";
        ExecStart = "${pkgs.authentik}/bin/ak worker";
        # Every unlock restarts the worker. SIGTERM waits for all running tasks, which
        # took up to 25 s; SIGINT is the immediate shutdown of Authentik. The queue in
        # PostgreSQL keeps an interrupted task, and the next worker runs it again.
        KillSignal = "SIGINT";
        SuccessExitStatus = [ 130 ];
      };
    };
    systemd.services.authentik = {
      description = "Authentik identity provider";
      requires = [ "authentik-migrate.service" "authentik-worker.service" "nas-control-plane-prepare.service" ];
      after = [ "authentik-migrate.service" "authentik-worker.service" "nas-control-plane-prepare.service" ];
      unitConfig.RequiresMountsFor = [ ];
      environment = authentikEnvironment // {
        AUTHENTIK_LISTEN__HTTP = "127.0.0.1:${toString authentikPort}";
      };
      serviceConfig = authentikServiceConfig // {
        RuntimeDirectory = "authentik-server";
        RuntimeDirectoryMode = "0750";
        # The outpost connects to the server's socket, so keep the sockets
        # where a second unit of the same user can reach them.
        TemporaryFileSystem = [ ];
        BindPaths = "/run/authentik-server:/dev/shm";
        # Only the server binds the privileged listener; the worker and
        # migration units must not be able to take the forward-auth ports.
        AmbientCapabilities = [ "CAP_NET_BIND_SERVICE" ];
        CapabilityBoundingSet = [ "CAP_NET_BIND_SERVICE" ];
        ExecStartPre = "${pkgs.coreutils}/bin/mkdir -p ${authentikDataDir}/data";
        ExecStart = "${pkgs.authentik}/bin/ak server";
        # The server and worker each run Authentik's startup migration check,
        # serialized on a database lock; on slow CPUs that alone has taken
        # three minutes before the server listens.
        TimeoutStartSec = "8min";
        # Quiescing protected services stops Authentik on every state restore and
        # reconcile; the 90s systemd default stretched every such stop.
        TimeoutStopSec = "30s";
        ExecStartPost = pkgs.writeShellScript "authentik-ready" ''
          exec ${pkgs.coreutils}/bin/timeout 450s ${pkgs.curl}/bin/curl \
            --fail --silent --show-error \
            --connect-timeout 1 --max-time 2 \
            --retry 450 --retry-delay 1 --retry-connrefused --retry-all-errors \
            http://127.0.0.1:${toString authentikPort}${cfg.identity.authentikPath}-/health/ready/
        '';
      };
    };

    services.copyparty = {
      enable = true;
      package = pkgs.copyparty.overridePythonAttrs (old: {
        dependencies = old.dependencies ++ lib.optional cfg.tftp.enable pkgs.python3Packages.partftpy;
      });
      openFilesLimit = 8192;
      settings = {
        i = "unix:660:copyparty:/run/copyparty/http.sock";
        hist = "/var/cache/copyparty";
        "dav-auth" = true;
        "no-robots" = true;
        "no-html" = true;
        "idp-h-usr" = "Remote-User";
        "idp-h-grp" = "Remote-Groups";
        # The default also splits on ":;+,", which are valid in group names.
        "idp-gsep" = "|";
        "auth-ord" = "idp";
        usernames = true;
        rproxy = 1;
        # NixOS's Unix-socket proxy presents to CopyParty from its dedicated
        # loopback proxy namespace, not from 127.0.0.1 itself.
        "xff-src" = "127.8.0.0/16";
        # Everyone here is signed in, and a family shares one address through a VPN
        # or router. The default shuts out all of them for a day after ten folders.
        "ban-403" = "60,2,10";
        dedup = true;
        # The default makes a link for a second copy. Cloud sync, SMB and other
        # readers that do not follow links would not see that file.
        reflink = true;
        e2dsa = true;
        e2ts = true;
        "re-maxage" = 300;
        # Share links are at /shares/s/. The route to them asks for no sign-in.
        "rp-loc" = "/shares";
        shr = "/s";
        "shr-adm" = "@nas_admin";
        "idp-store" = 3;
      } // lib.optionalAttrs cfg.tftp.enable {
        tftp = cfg.tftp.internalPort;
        # The firewall redirects the public port to this one at the address of
        # the LAN interface; a listener on loopback gets nothing. The port
        # itself stays closed.
        "tftp-i" = "0.0.0.0";
        "tftp-pr" = "${toString cfg.tftp.responsePortStart}-${toString cfg.tftp.responsePortEnd}";
      };
      globalExtraConfig = ''
        % ${copypartyUserConfigDir}
      '' + lib.optionalString cfg.tftp.enable ''
        % ${tftpVolume}
      '';
      accounts = { };
      groups = { };
      volumes = { };
    };

    services.syncthing = lib.mkIf cfg.syncthing.enable {
      enable = true;
      group = "copyparty";
      dataDir = syncthingDataDir;
      configDir = syncthingConfigDir;
      guiAddress = "127.0.0.1:${toString syncthingGuiPort}";
      openDefaultPorts = false;
      overrideDevices = false;
      overrideFolders = false;
      settings = {
        gui = {
          insecureAdminAccess = false;
          theme = "black";
        };
        options = {
          urAccepted = -1;
          localAnnounceEnabled = true;
          globalAnnounceEnabled = cfg.syncthing.internetDiscovery;
          relaysEnabled = cfg.syncthing.internetDiscovery;
          natEnabled = cfg.syncthing.internetDiscovery;
        };
      };
    };

    services.vaultwarden = lib.mkIf cfg.vaultwarden.enable {
      enable = true;
      dbBackend = "sqlite";
      backupDir = vaultwardenBackupDir;
      environmentFile = [ "${vaultwardenSecretDir}/environment" ];
      config = {
        DOMAIN = "${siteOrigin}/vault";
        ROCKET_ADDRESS = "127.0.0.1";
        ROCKET_PORT = vaultwardenPort;
        ENABLE_WEBSOCKET = true;
        SIGNUPS_ALLOWED = false;
        SIGNUPS_DOMAINS_WHITELIST = "";
        INVITATIONS_ALLOWED = true;
        # The desired state declares the provider, and its variables arrive in a
        # file of their own (managed-services-seed-v2.nix).
        SSO_ENABLED = true;
        SSO_ONLY = cfg.vaultwarden.ssoOnly;
        SSO_SIGNUPS_MATCH_EMAIL = true;
        SSO_ALLOW_UNKNOWN_EMAIL_VERIFICATION = false;
        SSO_SCOPES = "profile email offline_access";
        SSO_PKCE = true;
        SSO_AUTH_ONLY_NOT_SESSION = false;
        SSO_CLIENT_CACHE_EXPIRATION = 600;
        SHOW_PASSWORD_HINT = false;
        IP_HEADER = "X-Real-IP";
        IP_HEADER_TRUSTED_PROXIES = "local";
        LOG_LEVEL = "info";
      };
    };

    systemd.services.copyparty = {
      environment.XDG_CONFIG_HOME = lib.mkForce copypartyDataDir;
      serviceConfig.StateDirectory = lib.mkForce "";
      serviceConfig.WorkingDirectory = lib.mkForce copypartyDataDir;
      serviceConfig.Restart = "on-failure";
      serviceConfig.RestartSec = "5s";
    };
    # The indexing of CopyParty can crash while a new user arrives. The server
    # runs on, but knows no new user for deletions until it is restarted.
    systemd.services.nas-copyparty-watch = {
      description = "Restart CopyParty after a crash of its indexing";
      wantedBy = [ "nas-protected-services.target" ];
      partOf = [ "nas-protected-services.target" ];
      before = [ "copyparty.service" ];
      # The job mode leaves a stop that is on its way alone.
      script = ''
        set -o pipefail
        ${config.systemd.package}/bin/journalctl --follow --lines=0 --output=cat \
          --unit=copyparty.service --grep='^Exception in thread up2k-rescan' |
          while read -r _; do
            echo "The indexing of CopyParty crashed. Restarting CopyParty."
            ${config.systemd.package}/bin/systemctl --no-block --job-mode=fail try-restart copyparty.service || true
          done
      '';
      serviceConfig = {
        Restart = "always";
        RestartSec = "5s";
        CapabilityBoundingSet = "";
        LockPersonality = true;
        MemoryDenyWriteExecute = true;
        NoNewPrivileges = true;
        PrivateDevices = true;
        PrivateNetwork = true;
        PrivateTmp = true;
        ProtectHome = true;
        ProtectKernelModules = true;
        ProtectKernelTunables = true;
        ProtectSystem = "strict";
        RestrictAddressFamilies = [ "AF_UNIX" ];
        RestrictNamespaces = true;
        RestrictSUIDSGID = true;
        SystemCallArchitectures = "native";
      };
    };
    # Vaultwarden reads the hosts file but not mDNS, and it calls Authentik at
    # the public name.
    networking.hosts = lib.mkIf cfg.vaultwarden.enable { "127.0.0.1" = [ siteHost ]; };
    # Vaultwarden calls the canonical issuer on loopback, including the port
    # that external clients use when HTTPS is forwarded.
    systemd.sockets.nas-vaultwarden-oidc = lib.mkIf (vaultwardenOIDCPort != null) {
      description = "Listen for the forwarded OIDC authority on loopback";
      wantedBy = [ "sockets.target" ];
      listenStreams = [ "127.0.0.1:${toString vaultwardenOIDCPort}" ];
    };
    systemd.services.nas-vaultwarden-oidc = lib.mkIf (vaultwardenOIDCPort != null) {
      description = "Reach Authentik at Vaultwarden's public OIDC authority";
      serviceConfig = {
        ExecStart = "${pkgs.systemd}/lib/systemd/systemd-socket-proxyd --exit-idle-time=90s 127.0.0.1:${toString nasInternal.signInDoor}";
        DynamicUser = true;
        NoNewPrivileges = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        PrivateTmp = true;
      };
    };
    systemd.services.vaultwarden = lib.mkIf cfg.vaultwarden.enable {
      serviceConfig.StateDirectory = lib.mkForce "";
      serviceConfig.ReadWritePaths = [ vaultwardenDataDir ];
    };
  };

  config.systemd.services.nas-control-plane-prepare = {
    description = "Prepare boot-side identity and unlock control storage";
    before = [ "postgresql.service" "authentik-migrate.service" "authentik-worker.service" "authentik.service" ];
    requires = [ "nas-authentik-bootstrap-secrets.service" ]
      ++ lib.optional cfg.firstStart.enable "nas-first-login.service";
    # A new bootstrap identity restarts only this unit and expects the identity
    # stack to follow.
    wants = [
      "nas-authentik-bootstrap-secrets.service"
      "authentik-migrate.service"
      "authentik-worker.service"
      "authentik.service"
    ];
    after = [ "nas-authentik-bootstrap-secrets.service" ]
      ++ lib.optional cfg.firstStart.enable "nas-first-login.service";
    serviceConfig = {
      Type = "oneshot";
      RemainAfterExit = true;
      ExecStart = pkgs.writeShellScript "nas-control-plane-prepare" ''
        set -euo pipefail
        target=${lib.escapeShellArg controlPlaneRoot}
        ${pkgs.coreutils}/bin/install -d -m 0700 -o root -g root "$target/authentik-credentials"
        environment="$target/authentik-credentials/environment"
        api_token="$target/authentik-credentials/api-token"
        outpost_token="$target/authentik-credentials/outpost-token"
        secret_owner=${lib.escapeShellArg setupAdministrator}
        if [[ -s /var/lib/nas-setup/local-administrator.json ]]; then
          secret_owner="$(${pkgs.jq}/bin/jq -er \
            '.username | strings | select(test("\\A[a-z_][a-z0-9_-]{0,31}\\z"))' \
            /var/lib/nas-setup/local-administrator.json)"
        fi
        # A restored state names an account that the new system disk lacks.
        if ! ${pkgs.coreutils}/bin/id -u "$secret_owner" >/dev/null 2>&1; then
          echo "The administrator $secret_owner has no account on this system; root owns the secrets directory." >&2
          secret_owner=root
        fi
        ${pkgs.coreutils}/bin/install -d -m 0750 -o authentik -g authentik "$target/authentik"
        ${pkgs.coreutils}/bin/install -d -m 0700 -o postgres -g postgres "$target/postgresql"
        ${pkgs.coreutils}/bin/install -d -m 0700 -o "$secret_owner" -g users "$target/nas-secrets"
        link_root="''${NAS_CONTROL_PLANE_LINK_ROOT:-/var/lib}"
        # Check every destination before changing any of them. A real directory
        # holding service entries is pre-existing data, not a link this unit
        # owns. NixOS also seeds a user's home with /etc/skel dotfiles, which
        # are not service data and are safe to replace.
        for name in authentik postgresql nas-secrets; do
          destination="$link_root/$name"
          if [[ -L "$destination" ]]; then
            :
          elif [[ -d "$destination" ]]; then
            # Directory scaffolding and home skeleton dotfiles carry no service
            # state; any other file or a symlink does.
            unexpected="$(${pkgs.findutils}/bin/find "$destination" -mindepth 1 \
              \( -type l -o \( -type f ! -name '.*' \) \) -print -quit)"
            if [[ -n "$unexpected" ]]; then
              echo "Refusing to replace populated service data at $destination (found $unexpected)" >&2
              exit 1
            fi
          elif [[ -e "$destination" ]]; then
            echo "Refusing to replace unexpected service data at $destination" >&2
            exit 1
          fi
        done
        for name in authentik postgresql nas-secrets; do
          ${pkgs.coreutils}/bin/rm -rf -- "$link_root/$name"
          ${pkgs.coreutils}/bin/ln -s "$target/$name" "$link_root/$name"
        done
        ${pkgs.coreutils}/bin/install -d -m 0750 -o root -g authentik /run/nas-authentik
        # An update can run this unit again on an unlocked appliance. Activation
        # already selected the credentials that Authentik uses.
        if [[ -e ${lib.escapeShellArg "${secretRoot}/ready"} && -e ${lib.escapeShellArg authentikRuntimeEnvironmentFile} ]]; then
          exit 0
        fi
        ${pkgs.coreutils}/bin/rm -f -- \
          ${lib.escapeShellArg authentikRuntimeEnvironmentFile} \
          ${lib.escapeShellArg authentikRuntimeApiTokenFile} \
          ${lib.escapeShellArg authentikRuntimeOutpostTokenFile} \
          ${lib.escapeShellArg authentikUnlockedEnvironmentFile}
        if [[ ! -e /var/lib/nas-setup/state.json ]]; then
          ${pkgs.coreutils}/bin/ln -s "$environment" ${lib.escapeShellArg authentikRuntimeEnvironmentFile}
          ${pkgs.coreutils}/bin/ln -s "$api_token" ${lib.escapeShellArg authentikRuntimeApiTokenFile}
          exit 0
        fi
        # After setup, a locked boot gets a fresh Authentik key that never
        # reaches disk: enough to sign in and reach /unlock, while sessions
        # signed with it stop validating once activation layers the KeePass
        # environment over it and restarts Authentik.
        locked_environment="$(${pkgs.coreutils}/bin/mktemp /run/nas-authentik/environment.XXXXXX)"
        printf 'AUTHENTIK_SECRET_KEY=%s\n' "$(${pkgs.openssl}/bin/openssl rand -hex 64)" > "$locked_environment"
        ${pkgs.coreutils}/bin/chown root:authentik "$locked_environment"
        ${pkgs.coreutils}/bin/chmod 0640 "$locked_environment"
        ${pkgs.coreutils}/bin/mv -f -- "$locked_environment" ${lib.escapeShellArg authentikRuntimeEnvironmentFile}
        # The outpost token is the only Authentik credential that stays on disk
        # after setup. The API token of the first start goes at the first locked
        # boot that has the outpost token.
        if [[ -s "$outpost_token" ]]; then
          ${pkgs.coreutils}/bin/rm -f -- "$api_token"
          ${pkgs.coreutils}/bin/ln -s "$outpost_token" ${lib.escapeShellArg authentikRuntimeOutpostTokenFile}
        fi
        if [[ -e "$api_token" ]]; then
          ${pkgs.coreutils}/bin/ln -s "$api_token" ${lib.escapeShellArg authentikRuntimeApiTokenFile}
        else
          ${pkgs.coreutils}/bin/ln -s ${lib.escapeShellArg authentikApiTokenFile} ${lib.escapeShellArg authentikRuntimeApiTokenFile}
        fi
      '';
      NoNewPrivileges = false;
    };
  };

  config.systemd.services.nas-authentik-bootstrap-secrets = {
    description = "Create the first-boot-only Authentik runtime secrets";
    serviceConfig = {
      Type = "oneshot";
      RemainAfterExit = true;
      ExecStart = pkgs.writeShellScript "nas-authentik-bootstrap-secrets" ''
        set -euo pipefail
        target=${lib.escapeShellArg controlPlaneRoot}
        ${pkgs.coreutils}/bin/install -d -m 0700 -o root -g root "$target/authentik-credentials"
        environment=${lib.escapeShellArg "${authentikCredentialDir}/environment"}
        # Completed setup retires this file. Recreating it would bring back a
        # persistent key and AUTHENTIK_BOOTSTRAP_PASSWORD, which recreates akadmin.
        if [[ -e /var/lib/nas-setup/state.json ]]; then
          exit 0
        fi
        if [[ -e "$environment" ]]; then
          # Setup leaves the comment when it retires the password.
          if ! ${pkgs.gnugrep}/bin/grep -Eq "^(AUTHENTIK_BOOTSTRAP_PASSWORD=[[:xdigit:]]{48}|# bootstrap retired)$" "$environment"; then
            echo "Missing secure first-boot Authentik password; recover locally" >&2
            exit 1
          fi
          exit 0
        fi
        ${nasSetup}/bin/nas-setup check-first-start-admission
        ${pkgs.coreutils}/bin/install -d -m 0750 -o authentik -g authentik ${lib.escapeShellArg controlPlaneAuthentikDir}
        temporary="$(${pkgs.coreutils}/bin/mktemp ${lib.escapeShellArg "${authentikCredentialDir}/environment.XXXXXX"})"
        token_file="$temporary.token"
        trap '${pkgs.coreutils}/bin/rm -f -- "$temporary" "$token_file"' EXIT
        {
          token="$(${pkgs.openssl}/bin/openssl rand -hex 32)"
          printf '%s\n' 'AUTHENTIK_SECRET_KEY='"$(${pkgs.openssl}/bin/openssl rand -hex 64)"
          printf '%s\n' 'AUTHENTIK_BOOTSTRAP_TOKEN='"$token"
          # Generate private first-boot credentials at runtime, not in Nix output.
          bootstrap_password="$(${pkgs.openssl}/bin/openssl rand -hex 24)"
          printf '%s\n' 'AUTHENTIK_BOOTSTRAP_PASSWORD='"$bootstrap_password"
          unset bootstrap_password
          printf '%s\n' ${lib.escapeShellArg "AUTHENTIK_BOOTSTRAP_EMAIL=${cfg.identity.bootstrapEmail}"}
        } > "$temporary"
        printf '%s' "$token" > "$token_file"
        ${pkgs.coreutils}/bin/install -m 0400 -o root -g root "$token_file" ${lib.escapeShellArg "${authentikCredentialDir}/api-token"}
        # The environment marks completion, so it comes last and appears whole.
        ${pkgs.coreutils}/bin/chown root:authentik "$temporary"
        ${pkgs.coreutils}/bin/chmod 0640 "$temporary"
        ${pkgs.coreutils}/bin/sync "$temporary" ${lib.escapeShellArg "${authentikCredentialDir}/api-token"}
        ${pkgs.coreutils}/bin/mv -f "$temporary" "$environment"
        unset token
      '';
      UMask = "0077";
    };
  };
}
