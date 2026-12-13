{ config, lib, pkgs, nasInternal, ... }:

let
  authentikPackage = nasInternal.authentikPackage;
  cfg = config.nas;
  v2Source = nasInternal.v2Source;
  v2Go = "${nasInternal.nasV2}/bin/nas-v2";
  effectivePath = "/run/nas-control/effective.json";
  blueprintDir = "${nasInternal.authentikDataDir}/blueprints";
  nativeBlueprintDir = "${nasInternal.nasAuthentikBlueprints}/share/authentik/blueprints";
  blueprintName = "nas-managed-services-v2.yaml";
  # Keep NAS-synchronous imports outside native file discovery.
  managedBlueprintDir = "${nasInternal.authentikDataDir}/nas-managed";
  blueprintPath = "${managedBlueprintDir}/${blueprintName}";
  objectManifest = "/var/lib/nas-control/authentik-v2-objects.json";
  nextManifest = "/var/lib/nas-control/authentik-v2-objects.next.json";
  stagedBlueprint = "/run/nas-control/authentik-v2-blueprint.next.yaml";
  authentikEnvironment = nasInternal.authentikRuntimeEnvironmentFile;
  populateNativeBlueprints = pkgs.writeShellScript "nas-authentik-blueprints-populate" ''
    set -euo pipefail
    install -d -m 0750 -o authentik -g authentik ${lib.escapeShellArg blueprintDir}
    install -d -m 0750 -o authentik -g authentik ${lib.escapeShellArg managedBlueprintDir}
    # Retire the old discoverable generated file before starting the worker.
    rm -f -- ${lib.escapeShellArg "${blueprintDir}/${blueprintName}"}
    cp -a --no-preserve=ownership,mode ${lib.escapeShellArg "${nativeBlueprintDir}/."} ${lib.escapeShellArg blueprintDir}/
    if [[ -e /var/lib/nas-setup/state.json ]]; then
      rm -f -- ${lib.escapeShellArg "${blueprintDir}/nas-setup.yaml"}
    fi
  '';
  reconcileScript = pkgs.writeShellScript "nas-v2-authentik-blueprint-apply" ''
    set -euo pipefail
    export PYTHONPATH=${lib.escapeShellArg (toString v2Source)}
    ${pkgs.coreutils}/bin/rm -f -- ${lib.escapeShellArg "${blueprintDir}/${blueprintName}"}
    # A bounded retry covers transient native import failures and generation changes.
    # Persist possible object ownership before the importer runs (including reboot).
    for attempt in 1 2 3; do
      generation="$(${pkgs.coreutils}/bin/readlink -f /run/nas-control/current)"
      test -n "$generation"
      ${v2Go} authentik-blueprint generate \
        --effective "$generation/effective.json" \
        --blueprint ${lib.escapeShellArg stagedBlueprint} \
        --manifest ${lib.escapeShellArg objectManifest} \
        --next-manifest ${lib.escapeShellArg nextManifest} \
        --public-host ${lib.escapeShellArg cfg.identity.publicHost}
      ${pkgs.util-linux}/bin/runuser --user authentik -- \
        ${v2Go} authentik-blueprint publish \
        --source ${lib.escapeShellArg stagedBlueprint} \
        --blueprint ${lib.escapeShellArg blueprintPath}

      # The stock CLI discards apply results; the adapter checks them.
      if ${pkgs.util-linux}/bin/runuser \
        --user authentik \
        --preserve-environment \
        -- ${pkgs.coreutils}/bin/env \
          HOME=${lib.escapeShellArg nasInternal.authentikDataDir} \
          AUTHENTIK_BLUEPRINTS_DIR=${lib.escapeShellArg blueprintDir} \
          NAS_AUTHENTIK_BLUEPRINT_PATH=${lib.escapeShellArg blueprintPath} \
          ${authentikPackage}/bin/ak shell --command ${lib.escapeShellArg ((builtins.readFile ../../../scripts/authentik-apply-blueprint.py) + "\nmain()\n")}; then
        ${v2Go} authentik-blueprint commit \
          --manifest ${lib.escapeShellArg objectManifest} \
          --next-manifest ${lib.escapeShellArg nextManifest}
        if [[ "$generation" == "$(${pkgs.coreutils}/bin/readlink -f /run/nas-control/current)" ]]; then
          exit 0
        fi
      fi
      if [[ "$attempt" != 3 ]]; then
        ${pkgs.coreutils}/bin/sleep "$attempt"
      fi
    done
    echo "Authentik projection did not converge after three attempts" >&2
    exit 1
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
    # V2 imports its generated file outside discovery, not via the watcher.
    systemd.services.authentik.environment.AUTHENTIK_BLUEPRINTS_DIR = blueprintDir;
    systemd.services.authentik-worker.environment.AUTHENTIK_BLUEPRINTS_DIR = blueprintDir;
    systemd.services.authentik-migrate.environment.AUTHENTIK_BLUEPRINTS_DIR = blueprintDir;

    # Replace the REST CRUD reconciler. A normal lower-priority override is
    # sufficient here; unlike mkForce it does not bypass the repository's
    # audited module merge policy. No API token, HTTP access, pagination,
    # provider CRUD, outpost mutation, or membership mutation is required.
    systemd.services.nas-managed-services-authentik-reconcile = {
      description = lib.mkOverride 900 "Apply Managed Services V2 Authentik blueprint";
      requires = [ "nas-authentik-blueprints.service" ];
      after = [ "nas-authentik-blueprints.service" ];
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
        ReadWritePaths = [ blueprintDir managedBlueprintDir "/var/lib/nas-control" "/run/nas-control" ];
        RestrictAddressFamilies = lib.mkOverride 900 [ "AF_UNIX" ];
      };
    };
  };
}
