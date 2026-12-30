args:
let
  inherit (args)
    authentikApiTokenFile
    authentikPort
    authentikRuntimeApiTokenFile
    authentikRuntimeEnvironmentFile
    authentikRuntimeOutpostTokenFile
    authentikUnlockedEnvironmentFile
    authentikCredentialDir
    cfg
    lib
    pkgs
    secretRoot
    storageChoice
    storageToolPath
  ;

  # Regenerate vendorHash with scripts/go-vendor-hash.py after a go.mod change.
  buildGoModule = pkgs.buildGoModule.override {
    go = pkgs.buildPackages.callPackage ../../../go/toolchain.nix { };
  };
  # One build compiles the packages that the programs share once. Every NAS
  # repeats this build at each update.
  nasPrograms = buildGoModule {
    pname = "nas-programs";
    version = lib.removeSuffix "\n" (builtins.readFile ../../../VERSION);
    src = lib.cleanSource ../../../go;
    vendorHash = "sha256-tDuEBUAyiW/zkrQn+iJqMsqssN783NV9DNKsW5NdueQ=";
    subPackages = map (name: "cmd/${name}") (lib.attrNames (builtins.readDir ../../../go/cmd));
    env.CGO_ENABLED = 0;
    ldflags = [
      "-s"
      "-w"
      "-X github.com/TheDirepack/Nix-nas/go/internal/compiler.managedSchemaSHA256=${builtins.hashFile "sha256" ../../../schemas/managed-services-v3.schema.json}"
    ];
    # The compile-fail probes resolve the module via the local Go module cache.
    checkFlags = [ "-short" ];
    # The tests of `apply` record the revision in a history repository, and the
    # database of the backup secrets is tested with the real program.
    nativeCheckInputs = [ pkgs.gitMinimal pkgs.keepassxc ];
    preCheck = ''
      export NAS_V2_TEST_SCHEMA=${../../../schemas/managed-services-v3.schema.json}
      export NAS_V2_TEST_POLICY_DIR=${../../../services/nas_policy}
      export NAS_V2_TEST_EXAMPLES=${../../../spec/managed-services/examples}
      export NAS_V2_TEST_PRESETS=${../../../tests/fixtures/presets}
    '';
    # buildGoModule tests only the command, not the packages that it consists of.
    # The build sandbox refuses the setgid bit that the tests of oplock need.
    postCheck = ''
      mkdir -p ../schemas ../spec/managed-services
      ln -s "$NAS_V2_TEST_SCHEMA" ../schemas/managed-services-v3.schema.json
      ln -s "$NAS_V2_TEST_EXAMPLES" ../spec/managed-services/examples
      go list -deps ./cmd/nas-v2 | grep '^github.com/TheDirepack/Nix-nas/go/internal/' | grep -v '/oplock$' |
        xargs go test -short
    '';
  };
  # The programs that administrators and units start without a wrapper. The others
  # stay off the PATH, because they need the settings of theirs.
  nasCommands = pkgs.runCommand "nas-commands" { } ''
    mkdir -p "$out/bin"
    for name in nas-backup-secrets nas-cloud-sync nas-disk-test nas-old-versions nas-operation-run nas-power nas-setup-storage nas-unlock-api nas-v2; do
      ln -s ${nasPrograms}/bin/"$name" "$out/bin/"
      test -x "$out/bin/$name"
    done
  '';
  nasManagedServicesControl = pkgs.writeShellApplication {
    name = "nas-managed-services-control";
    text = ''
      ${storageChoice}
      export NAS_V2_SYSTEMCTL=${pkgs.systemd}/bin/systemctl
      export NAS_V2_JOURNALCTL=${pkgs.systemd}/bin/journalctl
      export NAS_V2_STORAGE_TOOLS=${lib.escapeShellArg storageToolPath}
      export NAS_V2_PODMAN=${pkgs.podman}/bin/podman
      export NAS_V2_SKOPEO=${pkgs.skopeo}/bin/skopeo
      export NAS_V2_CP=${pkgs.coreutils}/bin/cp
      export NAS_V2_RECOVERY_SET=${lib.escapeShellArg "${cfg.backup.stagingPath}/recovery-set.json"}
      exec ${nasPrograms}/bin/nas-v2 control "$@"
    '';
  };
  nasPreset = pkgs.writeShellApplication {
    name = "nas-preset";
    runtimeInputs = [ pkgs.btrfs-progs pkgs.cryptsetup pkgs.diffutils pkgs.util-linux pkgs.zfs nasCommands nasManagedServicesControl ];
    text = ''
      export NAS_PRESET_CATALOGUE=${lib.escapeShellArg (if cfg.presets.catalogue == null then "" else cfg.presets.catalogue)}
      export NAS_PRESET_APPS=/var/lib/nas-control/apps
      export NAS_PRESET_ROOT=${lib.escapeShellArg cfg.storageRoot}
      ${storageChoice}
      export NAS_PRESET_DATASET="$NAS_STORAGE_VOLUME"
      export NAS_PRESET_PUBLIC_HOST=${lib.escapeShellArg cfg.identity.publicHost}
      exec ${nasPrograms}/bin/nas-preset "$@"
    '';
  };
  nasManagedSession = pkgs.writeShellApplication {
    name = "nas-managed-session";
    text = ''
      exec ${nasPrograms}/bin/nas-v2 session "$@"
    '';
  };

  # Non-secret settings only: paths, unit names and optional consumers.
  nasSecretsConfig = pkgs.writeText "nas-secrets.json" (builtins.toJSON {
    schemaVersion = 1;
    database = cfg.secrets.keepassDatabase;
    keyFile = if cfg.secrets.keepassKeyFile == null then "" else cfg.secrets.keepassKeyFile;
    group = cfg.secrets.keepassGroup;
    inherit secretRoot;
    runtimeRoot = "/run/nas-secret-runtime";
    lockFile = "/run/lock/nas-secrets.lock";
    setupState = "/var/lib/nas-setup/state.json";
    storageRecord = "/var/lib/nas-storage/layout.json";
    protectedTarget = "nas-protected-services.target";
    authentikCredentialDir = authentikCredentialDir;
    inherit authentikRuntimeEnvironmentFile authentikUnlockedEnvironmentFile authentikRuntimeOutpostTokenFile;
    authentikApiTokenFile = authentikApiTokenFile;
    authentikRuntimeApiTokenFile = authentikRuntimeApiTokenFile;
    authentikReadyUrl = "http://127.0.0.1:${toString authentikPort}${cfg.identity.authentikPath}-/health/ready/";
    bootstrapEmail = cfg.identity.bootstrapEmail;
    operationRunner = "/run/current-system/sw/bin/nas-operation-run";
    features = {
      observability = cfg.observability.enable;
      grafana = cfg.observability.enable && cfg.observability.grafana.enable;
      ntfy = cfg.observability.ntfy.enable;
      nutWeb = cfg.power.ups.enable && cfg.power.ups.web.enable;
      vaultwarden = cfg.vaultwarden.enable;
      cloudSync = cfg.cloudSync.tasks != { };
      tailscale = cfg.remoteAccess.tailscale.enable;
      netbird = cfg.remoteAccess.netbird.enable;
      backup = cfg.backup.enable;
    };
  });

  nasSecrets = pkgs.writeShellApplication {
    name = "nas-secrets";
    runtimeInputs = [
      pkgs.coreutils
      pkgs.keepassxc
      pkgs.systemd
    ];
    text = ''
      export PATH=/run/wrappers/bin:$PATH
      export NAS_SECRETS_CONFIG=${nasSecretsConfig}
      exec ${nasPrograms}/bin/nas-secrets "$@"
    '';
  };
in
{
  inherit nasCommands nasPrograms nasSecrets nasSecretsConfig nasManagedSession nasPreset nasManagedServicesControl;
}
