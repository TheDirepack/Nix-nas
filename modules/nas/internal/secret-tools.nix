args:
let
  inherit (args)
    authentikApiTokenFile
    authentikPort
    authentikRuntimeApiTokenFile
    authentikRuntimeEnvironmentFile
    authentikRuntimeOutpostTokenFile
    authentikUnlockedEnvironmentFile
    bootstrapAuthentikCredentialDir
    cfg
    lib
    pkgs
    secretRoot
  ;

  # Regenerate vendorHash with scripts/go-vendor-hash.py after a go.mod change.
  buildGoModule = pkgs.buildGoModule.override {
    go = pkgs.buildPackages.callPackage ../../../go/toolchain.nix { };
  };
  buildNasGoModule = attrs: buildGoModule ({
    version = lib.removeSuffix "\n" (builtins.readFile ../../../VERSION);
    src = lib.cleanSource ../../../go;
    vendorHash = "sha256-GEhCE8PzsxU+0KmjYaox7i1iQamH/nHj7KcwJujotr0=";
    env.CGO_ENABLED = 0;
    ldflags = [ "-s" "-w" ];
    # The compile-fail probes resolve the module via the local Go module cache.
    checkFlags = [ "-short" ];
  } // attrs);
  nasKeepass = buildNasGoModule {
    pname = "nas-keepass";
    subPackages = [
      "cmd/nas-backup-status"
      "cmd/nas-doctor"
      "cmd/nas-identity-sync"
      "cmd/nas-keepass-setup"
      "cmd/nas-operation-run"
      "cmd/nas-setup"
      "cmd/nas-secrets"
      "cmd/nas-setup-storage"
      "cmd/nas-state"
      "cmd/nas-unlock-api"
      "cmd/nas-v2-apply-worker"
      "cmd/nas-zfs"
    ];
    meta.mainProgram = "nas-secrets";
  };

  nasV2ApplyWorker = pkgs.runCommand "nas-v2-apply-worker-bin" { } ''
    mkdir -p "$out/bin"
    ln -s ${nasKeepass}/bin/nas-v2-apply-worker "$out/bin/nas-v2-apply-worker"
  '';

  nasV2 = buildNasGoModule {
    pname = "nas-v2";
    subPackages = [ "cmd/nas-v2" ];
    preCheck = ''
      export NAS_V2_TEST_SCHEMA=${../../../schemas/managed-services-v3.schema.json}
      export NAS_V2_TEST_POLICY_DIR=${../../../services/nas_policy}
      export NAS_V2_TEST_EXAMPLES=${../../../spec/managed-services/examples}
    '';
    ldflags = [
      "-s"
      "-w"
      "-X main.managedSchemaSHA256=${builtins.hashFile "sha256" ../../../schemas/managed-services-v3.schema.json}"
    ];
    meta.mainProgram = "nas-v2";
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
    protectedTarget = "nas-protected-services.target";
    v2SystemdState = "/run/nas-control/systemd-reconciled.json";
    bootstrapAuthentikDir = bootstrapAuthentikCredentialDir;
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
      zfsEncryption = cfg.zfsEncryption.enable;
      vaultwarden = cfg.vaultwarden.enable;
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
      exec ${nasKeepass}/bin/nas-secrets "$@"
    '';
  };

  nasKeepassSetup = pkgs.writeShellApplication {
    name = "nas-keepass-setup";
    runtimeInputs = [
      pkgs.coreutils
      pkgs.keepassxc
      pkgs.util-linux
    ];
    text = ''
      export PATH=/run/wrappers/bin:$PATH
      exec ${nasKeepass}/bin/nas-keepass-setup "$@"
    '';
  };
in
{
  inherit buildNasGoModule nasKeepass nasKeepassSetup nasSecrets nasSecretsConfig nasV2ApplyWorker nasV2;
}
