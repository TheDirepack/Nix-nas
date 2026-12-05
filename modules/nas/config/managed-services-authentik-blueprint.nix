{ config, lib, pkgs, nasInternal, ... }:

let
  authentikPackage = nasInternal.authentikPackage;
  cfg = config.nas;
  v2Source = nasInternal.v2Source;
  v2Python = nasInternal.v2PythonCore;
  effectivePath = "/run/nas-control/effective.json";
  blueprintDir = "${nasInternal.authentikDataDir}/blueprints";
  nativeBlueprintDir = "${nasInternal.nasAuthentikBlueprints}/share/authentik/blueprints";
  blueprintName = "nas-managed-services-v2.yaml";
  # Keep NAS-synchronous imports outside native file discovery.
  managedBlueprintDir = "${blueprintDir}/.nas-managed";
  blueprintPath = "${managedBlueprintDir}/${blueprintName}";
  objectManifest = "/var/lib/nas-control/authentik-v2-objects.json";
  nextManifest = "/run/nas-control/authentik-v2-objects.next.json";
  authentikEnvironment = nasInternal.authentikRuntimeEnvironmentFile;
  populateNativeBlueprints = pkgs.writeShellScript "nas-authentik-blueprints-populate" ''
    set -euo pipefail
    install -d -m 0750 -o authentik -g authentik ${lib.escapeShellArg blueprintDir}
    cp -a --no-preserve=ownership,mode ${lib.escapeShellArg "${nativeBlueprintDir}/."} ${lib.escapeShellArg blueprintDir}/
    if [[ -e /var/lib/nas-setup/state.json ]]; then
      rm -f -- ${lib.escapeShellArg "${blueprintDir}/nas-setup.yaml"}
    fi
  '';
  reconcileScript = pkgs.writeShellScript "nas-v2-authentik-blueprint-apply" ''
    set -euo pipefail
    export PYTHONPATH=${lib.escapeShellArg (toString v2Source)}
    ${pkgs.coreutils}/bin/install -d -m 0750 -o authentik -g authentik ${lib.escapeShellArg managedBlueprintDir}

    ${v2Python}/bin/python ${v2Source}/nas_v2_authentik_blueprint.py generate \
      --effective ${lib.escapeShellArg effectivePath} \
      --blueprint ${lib.escapeShellArg blueprintPath} \
      --manifest ${lib.escapeShellArg objectManifest} \
      --next-manifest ${lib.escapeShellArg nextManifest} \
      --public-host ${lib.escapeShellArg cfg.identity.publicHost}

    # Use upstream validate/apply directly; the stock CLI discards apply's
    # boolean result. Keep the EnvironmentFile and native DB account.
    ${pkgs.util-linux}/bin/runuser \
      --user authentik \
      --preserve-environment \
      -- ${pkgs.coreutils}/bin/env \
        HOME=${lib.escapeShellArg nasInternal.authentikDataDir} \
        AUTHENTIK_BLUEPRINTS_DIR=${lib.escapeShellArg blueprintDir} \
        NAS_AUTHENTIK_BLUEPRINT_PATH=${lib.escapeShellArg blueprintPath} \
        ${authentikPackage}/bin/ak shell --command ${lib.escapeShellArg ((builtins.readFile ../../../scripts/authentik-apply-blueprint.py) + "\nmain()\n")}
    # Retire only the previous generated file after successful native apply.
    ${pkgs.coreutils}/bin/rm -f -- ${lib.escapeShellArg "${blueprintDir}/${blueprintName}"}

    ${v2Python}/bin/python ${v2Source}/nas_v2_authentik_blueprint.py commit \
      --manifest ${lib.escapeShellArg objectManifest} \
      --next-manifest ${lib.escapeShellArg nextManifest}
  '';
in
{
  config = {
    # Keep both repository-owned and generated blueprints in one writable
    # directory. The population service copies the immutable native tree so
    # Authentik's discovery walker sees nested system blueprints as files.
    # tmpfiles runs before the selector installs the compatibility symlink, so
    # it must target the dataset directory rather than /var/lib/authentik.
    systemd.tmpfiles.rules = [
      "d ${nasInternal.bootstrapAuthentikDataDir}/blueprints 0750 authentik authentik -"
    ];

    systemd.services.nas-authentik-blueprints = {
      description = "Populate the Authentik blueprint root";
      requires = [ "nas-bootstrap-runtime-select.service" ];
      after = [ "nas-bootstrap-runtime-select.service" ];
      before = [ "authentik-migrate.service" "authentik-worker.service" "authentik.service" ];
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        ExecStart = populateNativeBlueprints;
      };
    };

    systemd.services.authentik-migrate = {
      requires = [ "nas-authentik-blueprints.service" ];
      after = [ "nas-authentik-blueprints.service" ];
    };
    systemd.services.authentik-worker = {
      requires = [ "nas-authentik-blueprints.service" ];
      after = [ "nas-authentik-blueprints.service" ];
    };
    systemd.services.authentik = {
      requires = [ "nas-authentik-blueprints.service" ];
      after = [ "nas-authentik-blueprints.service" ];
    };

    # Authentik continues to discover its native and NAS setup blueprints.
    # V2 imports its generated hidden file synchronously, not via the watcher.
    systemd.services.authentik.environment.AUTHENTIK_BLUEPRINTS_DIR = blueprintDir;
    systemd.services.authentik-worker.environment.AUTHENTIK_BLUEPRINTS_DIR = blueprintDir;
    systemd.services.authentik-migrate.environment.AUTHENTIK_BLUEPRINTS_DIR = blueprintDir;

    # Replace the REST CRUD reconciler. A normal lower-priority override is
    # sufficient here; unlike mkForce it does not bypass the repository's
    # audited module merge policy. No API token, HTTP access, pagination,
    # provider CRUD, outpost mutation, or membership mutation is required.
    systemd.services.nas-managed-services-authentik-reconcile = {
      description = lib.mkOverride 900 "Apply Managed Services V2 Authentik blueprint";
      unitConfig.ConditionPathExists = lib.mkOverride 900 [ effectivePath authentikEnvironment ];
      environment = {
        # mkOverride 900 matches the audited overlay priority above and keeps
        # this definition winning over the identical base PYTHONPATH without
        # reintroducing mkForce.
        PYTHONPATH = lib.mkOverride 900 (toString v2Source);
        AUTHENTIK_BLUEPRINTS_DIR = blueprintDir;
      };
      serviceConfig = {
        ExecStart = lib.mkOverride 900 reconcileScript;
        EnvironmentFile = [ authentikEnvironment "-${nasInternal.authentikUnlockedEnvironmentFile}" ];
        ReadWritePaths = [ blueprintDir "/var/lib/nas-control" "/run/nas-control" ];
        RestrictAddressFamilies = lib.mkOverride 900 [ "AF_UNIX" ];
      };
    };
  };
}
