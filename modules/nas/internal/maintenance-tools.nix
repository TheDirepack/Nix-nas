args:
let
  inherit (args)
    authentikPort
    buildNasGoModule
    caddyInternalCaPath
    cfg
    config
    siteHost
    lib
    observabilitySecretDir
    pkgs
    storageChoice
  ;
  nasAlert = pkgs.writeShellApplication {
    name = "nas-alert";
    runtimeInputs = [ pkgs.coreutils pkgs.curl pkgs.jq pkgs.systemd pkgs.util-linux ];
    text = ''
      NAS_ALERT_HOST=${lib.escapeShellArg config.networking.hostName}
      NAS_ALERT_QUEUE=/var/lib/nas-alert
      NAS_ALERT_SECRETS=${lib.escapeShellArg observabilitySecretDir}
      NAS_ALERTMANAGER_URL=http://127.0.0.1:${toString cfg.observability.alertmanagerPort}/api/v2/alerts
      NAS_ALERT_BRIDGE_URL=http://127.0.0.1:${toString cfg.observability.alertNtfyBridgePort}/hook
      NAS_ALERT_NTFY_URL=http://127.0.0.1:${toString cfg.observability.ntfy.port}
      ${builtins.readFile ./nas-alert.sh}
    '';
  };

  # Empty means unconfigured; nas-update then asks an administrator.
  updateExternalProbeJson =
    lib.optionalString (cfg.update.externalProbeCommand != [ ]) (builtins.toJSON cfg.update.externalProbeCommand);

  # Empty means that nas-update accepts any fast-forward of the upstream branch.
  updateAllowedSigners = lib.optionalString (cfg.update.allowedSigners != [ ]) (
    toString (pkgs.writeText "nas-update-allowed-signers" (lib.concatLines cfg.update.allowedSigners))
  );

  nasUpdateBinary = buildNasGoModule {
    pname = "nas-update-binary";
    subPackages = [ "cmd/nas-update" ];
    meta.mainProgram = "nas-update";
  };

  nasUpdate = pkgs.writeShellApplication {
    name = "nas-update";
    runtimeInputs = [
      config.services.firewalld.package
      pkgs.btrfs-progs
      pkgs.coreutils
      pkgs.cryptsetup
      pkgs.git
      pkgs.iproute2
      pkgs.nix
      pkgs.nixos-rebuild-ng
      pkgs.openssh
      pkgs.systemd
      pkgs.util-linux
      pkgs.zfs
      config.services.postgresql.package
    ];
    text = ''
      export PATH=/run/wrappers/bin:$PATH
      export NAS_CONFIG_DIR=${lib.escapeShellArg cfg.configurationDir}
      export NAS_MACHINE_DIR=${lib.escapeShellArg cfg.machineDir}
      ${storageChoice}
      export NAS_AUTHENTIK_PORT=${toString authentikPort}
      export NAS_AUTHENTIK_PATH=${lib.escapeShellArg cfg.identity.authentikPath}
      export NAS_CADDY_CA_FILE=${lib.escapeShellArg caddyInternalCaPath}
      export NAS_FIREWALL_ENABLED=${if cfg.networking.enable && cfg.networking.firewall.enable then "1" else "0"}
      export NAS_FIREWALL_ZONE=${lib.escapeShellArg cfg.networking.firewall.zone}
      export NAS_LAN_HOST=${lib.escapeShellArg siteHost}
      export NAS_TRUSTED_INTERFACES=${lib.escapeShellArg (lib.concatStringsSep " " cfg.trustedInterfaces)}
      export NAS_UPDATE_EXTERNAL_PROBE_COMMAND_JSON=${lib.escapeShellArg updateExternalProbeJson}
      export NAS_UPDATE_ALLOWED_SIGNERS_FILE=${lib.escapeShellArg updateAllowedSigners}
      exec ${nasUpdateBinary}/bin/nas-update "$@"
    '';
  };

  nasRebuild = pkgs.writeShellApplication {
    name = "nas-rebuild";
    runtimeInputs = [ pkgs.git pkgs.nixos-rebuild-ng ];
    text = ''
      usage='Usage: nas-rebuild ACTION [OPTIONS]

      Build the installed NAS configuration with the settings of this machine.
      ACTION and OPTIONS are those of nixos-rebuild, for example switch or boot.
      The version of the NAS stays the one that runs; nas-update changes it.'
      case "''${1-}" in
        -h | --help) echo "$usage"; exit ;;
        "" | -*) echo "$usage" >&2; exit 2 ;;
      esac
      machine=()
      if [[ -e ${lib.escapeShellArg cfg.machineDir} ]]; then
        machine=(--override-input machine path:${lib.escapeShellArg cfg.machineDir})
      fi
      source=${lib.escapeShellArg cfg.configurationDir}
      flake=$source
      # The checkout can hold an update that was only fetched, or rolled back.
      revision=$(/run/current-system/sw/bin/nixos-version --configuration-revision 2>/dev/null) || revision=""
      if top=$(git -C "$source" rev-parse --show-toplevel 2>/dev/null); then
        [[ -n "$revision" ]] \
          || { echo "The running system does not say which version of $source it is. Run nas-update --apply first." >&2; exit 1; }
        git -C "$source" cat-file -e "$revision^{commit}" \
          || { echo "$source does not hold the running version $revision. Apply an update with nas-update first." >&2; exit 1; }
        directory=$(git -C "$source" rev-parse --show-prefix)
        flake="git+file://$top?rev=$revision&shallow=1''${directory:+&dir=''${directory%/}}"
      fi
      exec nixos-rebuild "$@" --flake "$flake#nas" "''${machine[@]}"
    '';
  };
in
{
  inherit
    nasAlert
    nasRebuild
    nasUpdate
    nasUpdateBinary
    updateExternalProbeJson
  ;
}
