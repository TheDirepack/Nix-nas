{ config, lib, pkgs, nasInternal, ... }:

let
  cfg = config.nas;
  v2Go = "${nasInternal.nasV2}/bin/nas-v2";
  effectivePath = "/run/nas-control/settled/effective.json";
  blueprintDir = "${nasInternal.authentikDataDir}/blueprints";
  nativeBlueprintDir = "${nasInternal.nasAuthentikBlueprints}/share/authentik/blueprints";
  blueprintName = "nas-managed-services-v2.yaml";
  # Keep NAS-synchronous imports outside native file discovery.
  managedBlueprintDir = "${nasInternal.authentikDataDir}/nas-managed";
  blueprintPath = "${managedBlueprintDir}/${blueprintName}";
  objectManifest = "/var/lib/nas-control/authentik-v2-objects.json";
  nextManifest = "/var/lib/nas-control/authentik-v2-objects.next.json";
  convergenceStatus = "/var/lib/nas-control/authentik-v2-convergence.json";
  stagedBlueprint = "/run/nas-control/authentik-v2-blueprint.next.yaml";
  importSecrets = "/run/nas-control/authentik-v2-import.env";
  authentikEnvironment = nasInternal.authentikRuntimeEnvironmentFile;
  populateNativeBlueprints = pkgs.writeShellScript "nas-authentik-blueprints-populate" ''
    set -euo pipefail
    install -d -m 0750 -o authentik -g authentik ${lib.escapeShellArg blueprintDir}
    install -d -m 0750 -o authentik -g authentik ${lib.escapeShellArg managedBlueprintDir}
    # Retire the old discoverable generated file before starting the worker.
    rm -f -- ${lib.escapeShellArg "${blueprintDir}/${blueprintName}"}
    cp -a --no-preserve=ownership,mode ${lib.escapeShellArg "${nativeBlueprintDir}/."} ${lib.escapeShellArg blueprintDir}/
  '';
  # The steps that both importers share. Only the importer gets the client
  # secrets that the blueprint names.
  importFunctions = ''
    set -euo pipefail
    exec 9>/run/nas-control/authentik-v2.lock
    import_blueprint() {
      case "$1" in
        publish)
          # A caller that tests the result turns "set -e" off in here.
          set -a
          # shellcheck source=/dev/null
          . ${lib.escapeShellArg importSecrets} || return
          set +a
          ${pkgs.coreutils}/bin/rm -f -- ${lib.escapeShellArg importSecrets} || return
          ${pkgs.util-linux}/bin/runuser --user authentik -- \
            ${v2Go} authentik-blueprint publish \
            --source ${lib.escapeShellArg stagedBlueprint} \
            --blueprint ${lib.escapeShellArg blueprintPath}
          ;;
        import)
          ${pkgs.util-linux}/bin/runuser \
            --user authentik \
            --preserve-environment \
            -- ${pkgs.coreutils}/bin/env \
              HOME=${lib.escapeShellArg nasInternal.authentikDataDir} \
              AUTHENTIK_BLUEPRINTS_DIR=${lib.escapeShellArg blueprintDir} \
              NAS_AUTHENTIK_BLUEPRINT_PATH=${lib.escapeShellArg blueprintPath} \
              ${nasInternal.nasApplyAuthentikBlueprint}
          ;;
      esac
    }
  '';
  generateArgs = effective: ''
    --effective "${effective}" \
        --blueprint ${lib.escapeShellArg stagedBlueprint} \
        --manifest ${lib.escapeShellArg objectManifest} \
        --next-manifest ${lib.escapeShellArg nextManifest} \
        --public-host ${lib.escapeShellArg cfg.identity.publicHost} \
        --secrets ${lib.escapeShellArg importSecrets}'';
  # The apply runs this before it starts the containers.
  prepareScript = pkgs.writeShellScript "nas-v2-sign-in-prepare" ''
    ${importFunctions}
    ${pkgs.util-linux}/bin/flock -x -w 60 9
    ${pkgs.coreutils}/bin/rm -f -- ${lib.escapeShellArg stagedBlueprint}
    ${v2Go} authentik-blueprint prepare \
      ${generateArgs "/run/nas-control/current/effective.json"}
    [[ -e ${lib.escapeShellArg stagedBlueprint} ]] || exit 0
    import_blueprint publish
    import_blueprint import
  '';
  reconcileScript = pkgs.writeShellScript "nas-v2-authentik-blueprint-apply" ''
    ${importFunctions}
    ${pkgs.coreutils}/bin/rm -f -- ${lib.escapeShellArg "${blueprintDir}/${blueprintName}"}
    record() {
      ${v2Go} authentik-blueprint record-convergence \
        --status ${lib.escapeShellArg convergenceStatus} \
        --generation "$generation_name" --attempt "$attempt" --outcome "$1" \
        --phase "''${2:-}" --exit-code "''${3:-0}" >/dev/null
    }
    require_step() {
      local phase="$1" code
      shift
      if "$@"; then return 0; else code=$?; fi
      record failed "$phase" "$code"
      return "$code"
    }
    # A bounded retry covers transient native import failures and generation changes.
    # Persist possible object ownership before the importer runs (including reboot).
    for attempt in 1 2 3; do
      # During an apply, the settled generation does not name the sign-ins that
      # were just prepared, and an import would remove them. The next apply
      # waits for the lock before it prepares its own.
      while ${pkgs.util-linux}/bin/flock -x 9
        [[ -n "$(${pkgs.systemd}/bin/systemctl show --property=Job --value nas-managed-services-reconcile.service)" ]]; do
        ${pkgs.util-linux}/bin/flock -u 9
        ${pkgs.coreutils}/bin/sleep 2
      done
      generation_name=""
      if generation="$(${pkgs.coreutils}/bin/readlink -f /run/nas-control/settled)" && [[ -f "$generation/effective.json" ]]; then
        generation_name="''${generation##*/}"
      else
        code=$?
        record failed select-generation "$code"
        exit "$code"
      fi
      record applying
      require_step generate ${v2Go} authentik-blueprint generate \
        ${generateArgs "$generation/effective.json"}
      require_step publish import_blueprint publish
      if import_blueprint import; then
        require_step commit ${v2Go} authentik-blueprint commit \
          --manifest ${lib.escapeShellArg objectManifest} \
          --next-manifest ${lib.escapeShellArg nextManifest}
        if current="$(${pkgs.coreutils}/bin/readlink -f /run/nas-control/settled)"; then
          if [[ "$generation" == "$current" ]]; then
            record converged
            exit 0
          fi
          phase=generation-changed
          code=0
        else
          code=$?
          record failed compare-generation "$code"
          exit "$code"
        fi
        if [[ "$attempt" != 3 ]]; then
          record superseded "$phase" "$code"
        fi
      else
        code=$?
        phase=import
        if [[ "$attempt" != 3 ]]; then
          record retrying "$phase" "$code"
        fi
      fi
      if [[ "$attempt" != 3 ]]; then
        ${pkgs.util-linux}/bin/flock -u 9
        # A newer generation is imported at once, a failed import after a while.
        if [[ "$phase" == import ]]; then
          # On a new appliance the worker first has to import Authentik's own flows.
          ${pkgs.coreutils}/bin/sleep $((attempt * 30))
        fi
      fi
    done
    record exhausted "$phase" "$code"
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
      "d ${nasInternal.controlPlaneAuthentikDir}/blueprints 0750 authentik authentik -"
    ];

    systemd.services.nas-authentik-blueprints = {
      description = "Populate the Authentik blueprint root";
      requires = [ "nas-control-plane-prepare.service" ];
      after = [ "nas-control-plane-prepare.service" ];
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

    # The import needs no API token and no network.
    systemd.services.nas-managed-services-authentik-reconcile = {
      description = "Apply Managed Services V2 Authentik blueprint";
      wantedBy = [ "nas-protected-services.target" ];
      partOf = [ "nas-protected-services.target" ];
      onFailure = nasInternal.failureAlert;
      # First-boot identity uses Authentik's bootstrap token. Apply the V2
      # capability projection only after that one-time bootstrap has completed.
      # Applications that need base identity state declare `completed` on the
      # identity job in the desired state instead.
      requires = [ "authentik.service" "nas-identity-bootstrap.service" ];
      after = [
        "authentik.service"
        "nas-identity-bootstrap.service"
        "nas-managed-services-reconcile.service"
      ];
      unitConfig.ConditionPathExists = [ effectivePath authentikEnvironment ];
      environment.AUTHENTIK_BLUEPRINTS_DIR = blueprintDir;
      serviceConfig = {
        Type = "oneshot";
        ExecStart = reconcileScript;
        EnvironmentFile = [ authentikEnvironment "-${nasInternal.authentikUnlockedEnvironmentFile}" ];
        UMask = "0077";
        NoNewPrivileges = true;
        PrivateTmp = true;
        PrivateDevices = true;
        ProtectHome = true;
        ProtectSystem = "strict";
        ReadWritePaths = [ blueprintDir managedBlueprintDir "/var/lib/nas-control" "/run/nas-control" ];
        ProtectKernelTunables = true;
        ProtectKernelModules = true;
        ProtectKernelLogs = true;
        ProtectControlGroups = true;
        RestrictAddressFamilies = [ "AF_UNIX" ];
        RestrictRealtime = true;
        RestrictSUIDSGID = true;
        LockPersonality = true;
      };
    };

    # The settled link selects the last generation that no rollback can take
    # back. Identity follows it: an edit that fails must not delete the groups of
    # an application, because the rollback cannot bring their members back.
    systemd.paths.nas-managed-services-authentik-reconcile = {
      description = "Watch V2 generation changes for Authentik projection";
      wantedBy = [ "nas-protected-services.target" ];
      partOf = [ "nas-protected-services.target" ];
      pathConfig = {
        PathChanged = "/run/nas-control/settled";
        Unit = "nas-managed-services-authentik-reconcile.service";
      };
    };

    systemd.services.nas-managed-services-sign-in-prepare = {
      description = "Give new applications their entry in Authentik before they start";
      partOf = [ "nas-protected-services.target" ];
      after = [ "authentik.service" ];
      unitConfig.ConditionPathExists = authentikEnvironment;
      environment.AUTHENTIK_BLUEPRINTS_DIR = blueprintDir;
      serviceConfig = config.systemd.services.nas-managed-services-authentik-reconcile.serviceConfig // {
        ExecStart = prepareScript;
        TimeoutStartSec = "3min";
      };
    };
  };
}
