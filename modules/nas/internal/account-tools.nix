args:
let
  inherit (args)
    appliancePages
    authentikApiTokenFile
    authentikBootstrapTokenFile
    authentikPort
    buildNasGoModule
    caddyInternalCaPath
    cfg
    config
    copypartyUserConfigDir
    lib
    nasAlert
    nasKeepass
    nasManagedServicesControl
    nasPreset
    nasSecrets
    nasUpdate
    nasV2
    nasZfsCreateEncryptedDataset
    nasZfsMountCheck
    pkgs
    shareRoot
    syncthingConfigDir
    syncthingGuiPort
  ;

  # Wrapped by the shell applications below, so the unconfigured binaries stay
  # out of bin/ and cannot shadow the wrappers on PATH.
  nasServiceCommands = buildNasGoModule {
    pname = "nas-service-commands";
    subPackages = [
      "cmd/nas-doctor"
      "cmd/nas-identity-sync"
      "cmd/nas-lan-management"
      "cmd/nas-mcp"
      "cmd/nas-setup"
      "cmd/nas-state"
    ];
    postInstall = ''
      mkdir -p "$out/libexec"
      mv "$out"/bin/* "$out/libexec/"
    '';
  };
  nasIdentitySyncScript = "${nasServiceCommands}/libexec/nas-identity-sync";
  nasIdentitySync = pkgs.writeShellApplication {
    name = "nas-identity-sync";
    runtimeInputs = [ pkgs.coreutils pkgs.systemd ];
    text = ''
      export NAS_AUTHENTIK_URL=http://127.0.0.1:${toString authentikPort}${lib.removeSuffix "/" cfg.identity.authentikPath}
      export NAS_AUTHENTIK_TOKEN_FILE=${lib.escapeShellArg authentikApiTokenFile}
      export NAS_AUTHENTIK_BOOTSTRAP_TOKEN_FILE="''${NAS_AUTHENTIK_BOOTSTRAP_TOKEN_FILE:-${lib.escapeShellArg authentikBootstrapTokenFile}}"
      export NAS_PUBLIC_HOST=${lib.escapeShellArg cfg.identity.publicHost}
      export NAS_SHARE_ROOT=${lib.escapeShellArg shareRoot}
      export NAS_SYNCTHING_ENABLE=${if cfg.syncthing.enable then "1" else "0"}
      export NAS_SYNCTHING_CONFIG_DIR=${lib.escapeShellArg syncthingConfigDir}
      export NAS_SYNCTHING_USER=${lib.escapeShellArg config.services.syncthing.user}
      export NAS_SYNCTHING_URL=http://127.0.0.1:${toString syncthingGuiPort}
      exec ${nasIdentitySyncScript} "$@"
    '';
  };

  nasSetupStorage = pkgs.writeShellScript "nas-setup-storage" ''
    export PATH=${lib.makeBinPath [ pkgs.zfs pkgs.util-linux nasZfsCreateEncryptedDataset nasZfsMountCheck ]}
    exec ${nasKeepass}/bin/nas-setup-storage ${lib.escapeShellArg cfg.zfsPool} ${lib.escapeShellArg cfg.zfsDataset} ${lib.escapeShellArg cfg.zfsRoot}
  '';

  nasSetupScript = "${nasServiceCommands}/libexec/nas-setup";
  nasSetup = pkgs.writeShellApplication {
    name = "nas-setup";
    runtimeInputs = [
      pkgs.coreutils
      pkgs.keepassxc
      pkgs.shadow
      pkgs.systemd
      pkgs.util-linux
      pkgs.zfs
      nasManagedServicesControl
      nasIdentitySync
      nasSecrets
      nasZfsCreateEncryptedDataset
      nasZfsMountCheck
    ];
    text = ''
      export PATH=/run/wrappers/bin:$PATH
      export NAS_SETUP_STORAGE_BIN=${nasSetupStorage}
      export NAS_KEEPASS_DATABASE=${lib.escapeShellArg cfg.secrets.keepassDatabase}
      export NAS_KEEPASS_KEY_FILE=${lib.escapeShellArg (if cfg.secrets.keepassKeyFile == null then "" else cfg.secrets.keepassKeyFile)}
      export NAS_STORAGE_BACKEND=${lib.escapeShellArg cfg.storageBackend}
      export NAS_ZFS_POOL=${lib.escapeShellArg cfg.zfsPool}
      export NAS_ZFS_DATASET=${lib.escapeShellArg cfg.zfsDataset}
      export NAS_ZFS_ROOT=${lib.escapeShellArg cfg.zfsRoot}
      export NAS_ZFS_ENCRYPTION_ENABLE=${if cfg.zfsEncryption.enable then "1" else "0"}
      export NAS_SHARE_ROOT=${lib.escapeShellArg shareRoot}
      export NAS_SYNCTHING_ENABLE=${if cfg.syncthing.enable then "1" else "0"}
      export NAS_PUBLIC_HOST=${lib.escapeShellArg cfg.identity.publicHost}
      export NAS_SETUP_STATE=/var/lib/nas-setup/state.json
      export NAS_SETUP_JOURNAL=/var/lib/nas-setup/first-start-journal.json
      export NAS_REQUIRE_INSTALLATION_ENROLLMENT=${if cfg.installationReady && !args.nasInstallationReadyTestFixture then "1" else "0"}
      export NAS_FIRST_START_STATUS=/var/lib/nas-first-start/status.json
      exec ${nasSetupScript} "$@"
    '';
  };

  mkPathAuthority = {
    name,
    source,
    sensitive ? false,
    optional ? false,
    owner ? "root",
    group ? "root",
    rootMode ? (if sensitive then "0700" else "0750"),
    restoreStrategy ? "path-policy",
  }: {
    inherit name source sensitive optional owner group rootMode restoreStrategy;
    kind = "path";
  };

  # State bundles are deliberately small: they move runtime-editable control
  # configuration, not application databases or user data. Restic/native dump
  # jobs and ZFS snapshots own those larger recovery domains.
  stateRegistry = [
    (mkPathAuthority {
      name = "managed-services";
      source = "/var/lib/nas-control/services";
      owner = "root";
      group = "nas-operations";
      rootMode = "0750";
    })
    (mkPathAuthority {
      name = "copyparty-config";
      source = copypartyUserConfigDir;
      sensitive = true;
      owner = "copyparty";
      group = "copyparty";
      rootMode = "0770";
    })
    (mkPathAuthority {
      name = "audit-log";
      source = "/var/lib/nas-audit";
      rootMode = "0700";
      restoreStrategy = "append-only";
    })
  ]
  ++ lib.optional cfg.mcp.enable (mkPathAuthority {
    name = "agents";
    source = "/var/lib/nas-control/agents";
    rootMode = "0700";
  })
  ++ lib.optionals cfg.networking.enable [
    (mkPathAuthority {
      name = "networkmanager";
      source = "/etc/NetworkManager/system-connections";
      sensitive = true;
      rootMode = "0700";
    })
  ]
;

  # Exporting these file authorities does not require stopping application
  # databases or user workloads. Restore still restarts the native owners that
  # consume the restored control configuration.
  stateQuiesceUnits = [ ];

  stateRestoreUnits = [
    "nas-protected-services.target"
  ]
  ++ lib.optional cfg.networking.enable "NetworkManager.service"
  ++ lib.optional (cfg.networking.enable && cfg.networking.firewall.enable) "firewalld.service";

  stateRegistryFile = pkgs.writeText "nas-state-authorities.json" (builtins.toJSON stateRegistry);

  nasStateScript = "${nasServiceCommands}/libexec/nas-state";
  nasState = pkgs.writeShellApplication {
    name = "nas-state";
    runtimeInputs = [
      pkgs.coreutils
      pkgs.systemd
      pkgs.util-linux
    ] ++ lib.optional cfg.networking.enable pkgs.networkmanager;
    text = ''
      # The binary runs as root: commands, roots and test switches come only
      # from this wrapper, never from the caller's environment.
      unset NAS_STATE_ALLOW_UNPRIVILEGED NAS_STATE_REGISTRY_JSON NAS_OPERATION_ROOT
      export NAS_STATE_ROLLBACK_ROOT=/var/lib/nas-state
      export NAS_STATE_RESTORE_JOURNAL=/var/lib/nas-state/restore-operation.json
      export NAS_STATE_EXPORT_QUIESCE=1
      export NAS_STATE_REGISTRY_FILE=${stateRegistryFile}
      export NAS_STATE_RUNTIME_ROOT=/run/nas-state
      export NAS_STATE_QUIESCE_UNITS_JSON=${lib.escapeShellArg (builtins.toJSON stateQuiesceUnits)}
      export NAS_STATE_RESTORE_UNITS_JSON=${lib.escapeShellArg (builtins.toJSON stateRestoreUnits)}
      export NAS_STATE_SIGNING_KEY=/run/nas-secrets/state/bundle-signing-key
      export NAS_VERSION=${lib.escapeShellArg (lib.removeSuffix "\n" (builtins.readFile ../../../VERSION))}
      export NAS_SOURCE_REVISION=${lib.escapeShellArg (toString ../../..)}
      exec ${nasStateScript} "$@"
    '';
  };

  nasDoctorScript = "${nasServiceCommands}/libexec/nas-doctor";
  nasDoctor = pkgs.writeShellApplication {
    name = "nas-doctor";
    runtimeInputs = [ pkgs.coreutils pkgs.systemd config.boot.zfs.package ];
    text = ''
      export NAS_V2_GO_BIN=${nasV2}/bin/nas-v2
      export NAS_V2_SPEC=/var/lib/nas-control/services
      export NAS_V2_SCHEMA=/etc/nas-control/managed-services-v3.schema.json
      export NAS_V2_EFFECTIVE=/run/nas-control/effective.json
      export NAS_BACKUP_POLICY=/etc/nas-control/backup-policy.json
      export NAS_ALERTING=${if cfg.alerting.enable then "1" else "0"}
      export NAS_PASSWORD_DATABASE=${lib.escapeShellArg cfg.secrets.keepassDatabase}
      export NAS_STORAGE_BACKEND=${lib.escapeShellArg cfg.storageBackend}
      export NAS_ZFS_POOL=${lib.escapeShellArg cfg.zfsPool}
      export NAS_ZFS_DATASET=${lib.escapeShellArg cfg.zfsDataset}
      export NAS_SETUP_STATE=/var/lib/nas-setup/state.json
      export NAS_SETUP_JOURNAL=/var/lib/nas-setup/first-start-journal.json
      export NAS_FIRST_START_STATUS=/var/lib/nas-first-start/status.json
      export NAS_STATE_REGISTRY_FILE=${stateRegistryFile}
      export NAS_VERSION_FILE=${../../../VERSION}
      exec ${nasDoctorScript} "$@"
    '';
  };

  # Launcher entries for administrators. The appliance's Caddy routes check the
  # group again.
  appliancePagesBlueprint = pkgs.writeText "nas-appliance-pages.yaml" (''
    # yaml-language-server: $schema=https://goauthentik.io/blueprints/schema.json
    version: 1
    metadata:
      name: NAS appliance pages
      labels:
        blueprints.goauthentik.io/instantiate: "true"
    entries:
  '' + lib.concatMapStrings (page: ''
      - model: authentik_core.application
        identifiers:
          slug: nas-${page.name}
        attrs:
          name: ${page.title}
          group: NAS administration
          meta_launch_url: https://${cfg.identity.publicHost}/${page.name}/
      - model: authentik_policies.policybinding
        identifiers:
          target: !Find [authentik_core.application, [slug, nas-${page.name}]]
          order: 0
        attrs:
          group: !Find [authentik_core.group, [name, nas_admin]]
          enabled: true
          negate: false
  '') (lib.filter (page: page ? title) appliancePages));

  nasAuthentikBlueprints = pkgs.runCommand "nas-authentik-blueprints" { } ''
    mkdir -p "$out/share/authentik/blueprints"
    cp -a ${pkgs.authentik.src}/blueprints/. "$out/share/authentik/blueprints/"
    chmod -R u+w "$out/share/authentik/blueprints"
    install -m 0444 ${../../../authentik/blueprints/syncthing/nas-syncthing-user-settings.yaml} \
      "$out/share/authentik/blueprints/nas-user-settings.yaml"
    install -m 0444 ${../../../authentik/blueprints/nas-automation.yaml} \
      "$out/share/authentik/blueprints/nas-automation.yaml"
    install -m 0444 ${appliancePagesBlueprint} \
      "$out/share/authentik/blueprints/nas-appliance-pages.yaml"
  '';

  # Applies the blueprint of NAS_AUTHENTIK_BLUEPRINT_PATH. The stock CLI discards
  # apply results; the adapter checks them.
  nasApplyAuthentikBlueprint = pkgs.writeShellScript "nas-apply-authentik-blueprint" ''
    exec ${pkgs.authentik}/bin/ak shell --command ${lib.escapeShellArg ((builtins.readFile ../../../scripts/authentik-apply-blueprint.py) + "\nmain()\n")}
  '';

  nasControl = buildNasGoModule {
    pname = "nas-control";
    subPackages = [
      "cmd/nas-backup-secrets"
      "cmd/nas-backup-status"
      "cmd/nas-cloud-sync"
      "cmd/nas-disk-test"
      "cmd/nas-old-versions"
      "cmd/nas-operation-run"
      "cmd/nas-power"
    ];
    # The database of the backup secrets is tested with the real program.
    nativeCheckInputs = [ pkgs.keepassxc ];
    meta.mainProgram = "nas-operation-run";
  };

  hangar = pkgs.callPackage ../../../packages/hangar { };

  nasBackupStatus = pkgs.writeShellApplication {
    name = "nas-backup-status";
    runtimeInputs = [ pkgs.coreutils ];
    text = ''
      export NAS_BACKUP_POLICY=/etc/nas-control/backup-policy.json
      exec ${nasControl}/bin/nas-backup-status "$@"
    '';
  };
  # A recording that fails must not change the result of the run, but the status
  # then knows nothing about that run.
  recordBackupRun = verb: name: "-${pkgs.writeShellScript "nas-backup-status-${verb}-${name}" ''
    ${nasBackupStatus}/bin/nas-backup-status ${verb} ${name} && exit 0
    ${lib.optionalString cfg.alerting.enable ''
      ${nasAlert}/bin/nas-alert \
        ${lib.escapeShellArg "The result of a ${name} run is not recorded"} \
        ${lib.escapeShellArg "The status of the ${name} on ${config.networking.hostName} is unknown until the next recorded run. Check the free space and the permissions of /var/lib/nas-backup/status, read the journal of the unit, then start it again."}
    ''}
    exit 1
  ''}";

  nasCockpitDispatch = buildNasGoModule {
    pname = "nas-cockpit-api";
    subPackages = [ "cmd/nas-cockpit-api" ];
    meta.mainProgram = "nas-cockpit-api";
  };
  nasCockpitApiScript = "${nasCockpitDispatch}/bin/nas-cockpit-api";
  nasCockpitGate = buildNasGoModule {
    pname = "nas-cockpit-gate";
    subPackages = [ "cmd/nas-cockpit-gate" ];
    meta.mainProgram = "nas-cockpit-gate";
  };
  # Both programs run the operations of package cockpitapi.
  cockpitApiProgram = { name, program, extraInputs ? [ ] }: pkgs.writeShellApplication {
    inherit name;
    runtimeInputs = [
      pkgs.coreutils pkgs.git pkgs.hostname pkgs.sanoid pkgs.smartmontools pkgs.systemd pkgs.util-linux pkgs.zfs
      nasDoctor nasManagedServicesControl nasPreset nasIdentitySync nasSetup nasUpdate
    ] ++ extraInputs;
    text = ''
      export NAS_STORAGE_BACKEND=${lib.escapeShellArg cfg.storageBackend}
      export NAS_ZFS_POOL=${lib.escapeShellArg cfg.zfsPool}
      export NAS_ZFS_DATASET=${lib.escapeShellArg cfg.zfsDataset}
      export NAS_ZFS_ROOT=${lib.escapeShellArg cfg.zfsRoot}
      export NAS_CONFIG_DIR=${lib.escapeShellArg cfg.configurationDir}
      export NAS_IDENTITY_URL=${lib.escapeShellArg cfg.identity.authentikPath}
      export NAS_FIRST_START_CONFIG=${lib.escapeShellArg cfg.firstStart.configFile}
      export NAS_FIRST_START_STATUS=/var/lib/nas-first-start/status.json
      export NAS_PUBLIC_HOST=${lib.escapeShellArg cfg.identity.publicHost}
      export NAS_AUTHENTIK_BOOTSTRAP_TOKEN_FILE=/run/nas-authentik/api-token
      export NAS_SETUP_BIN=${nasSetup}/bin/nas-setup
      export NAS_CADDY_CA_FILE=${caddyInternalCaPath}
      export NAS_PASSWORD_DATABASE=${lib.escapeShellArg cfg.secrets.keepassDatabase}
      exec ${program} "$@"
    '';
  };
  nasMcp = cockpitApiProgram { name = "nas-mcp"; program = "${nasServiceCommands}/libexec/nas-mcp"; };
  nasCockpitApi = cockpitApiProgram {
    name = "nas-cockpit-api";
    program = nasCockpitApiScript;
    # The page Agents asks this program for its tools, and is off without it.
    extraInputs = lib.optional cfg.mcp.enable nasMcp;
  };

in
{
  inherit
    nasIdentitySyncScript nasIdentitySync
    nasSetupScript nasSetup nasStateScript nasState nasDoctorScript nasDoctor nasAuthentikBlueprints nasApplyAuthentikBlueprint
    nasCockpitApiScript nasCockpitApi nasCockpitDispatch nasCockpitGate nasMcp nasBackupStatus nasControl nasServiceCommands hangar recordBackupRun
  ;
}
