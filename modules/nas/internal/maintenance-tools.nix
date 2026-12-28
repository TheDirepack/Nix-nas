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
    pkgs
    storageChoice
  ;
  sanoidPolicy = {
    autosnap = true;
    autoprune = true;
    frequently = 0;
    hourly = 24;
    daily = 14;
    weekly = 8;
    monthly = 12;
    yearly = 3;
    monitor = true;
    frequently_warn = 0;
    frequently_crit = 0;
    hourly_warn = "90m";
    hourly_crit = "4h";
    daily_warn = "28h";
    daily_crit = "36h";
    weekly_warn = "9d";
    weekly_crit = "12d";
    monthly_warn = "35d";
    monthly_crit = "45d";
    yearly_warn = "400d";
    yearly_crit = "500d";
    capacity_warn = 80;
    capacity_crit = 90;
  };

  sanoidTemplate = pkgs.writeText "sanoid-template.conf" (lib.generators.toINI { } {
    template_production = sanoidPolicy;
  });
  existingSnapshots = lib.catAttrs "dataset"
    (lib.filter (entry: entry.snapshots) (lib.attrValues cfg.existingDatasets));
  # Sanoid with the datasets of this NAS.
  nasSanoid = pkgs.writeShellApplication {
    name = "nas-sanoid";
    runtimeInputs = [ pkgs.coreutils pkgs.sanoid ];
    text = ''
      ${storageChoice}
      # One recursive snapshot covers all children, so a check of the root shows
      # how fresh they are. A new child has no monthly or yearly snapshot until
      # the next one is due.
      recursive=no
      if [[ "''${1:-}" == --cron ]]; then recursive=zfs; fi
      configuration="$(mktemp -d)"
      trap 'rm -rf -- "$configuration"' EXIT
      {
        cat ${sanoidTemplate}
        printf '[%s]\nuse_template=production\nrecursive=%s\n' "$NAS_STORAGE_VOLUME" "$recursive"
        existing=(${lib.escapeShellArgs existingSnapshots})
        for dataset in "''${existing[@]}"; do
          depth="$recursive"
          # The dataset of the NAS has its own snapshots.
          if [[ "$NAS_STORAGE_VOLUME" == "$dataset"/* ]]; then depth=no; fi
          printf '[%s]\nuse_template=production\nrecursive=%s\n' "$dataset" "$depth"
        done
      } > "$configuration/sanoid.conf"
      sanoid "$@" --configdir "$configuration"
    '';
  };

  # Keep notification credentials out of process arguments.
  nasAlert = pkgs.writeShellApplication {
    name = "nas-alert";
    runtimeInputs = [
      pkgs.coreutils
      pkgs.curl
      pkgs.systemd
      pkgs.util-linux
    ];
    text = ''
      set -euo pipefail
      title="''${1:-NAS alert on ${config.networking.hostName}}"
      body="''${2:-See journalctl on ${config.networking.hostName}.}"
      if [[ "$title" == *$'\r'* || "$title" == *$'\n'* || ''${#title} -gt 200 ]]; then
        echo "Alert titles must be one line and at most 200 characters." >&2
        exit 2
      fi
      password_file=/run/nas-secrets/observability/ntfy-admin-password
      topic_file=/run/nas-secrets/observability/ntfy-topic

      # Every alert waits in the queue until ntfy accepted it.
      queue=/var/lib/nas-alert
      install -d -m 0700 "$queue"
      if [[ "''${1:-}" != --flush ]]; then
        entry="$(mktemp "$queue/$(date +%s%N).XXXXXX")"
        printf '%s\n%s (at %s)' "$title" "$body" "$(date '+%F %T')" > "$entry"
        mv -- "$entry" "$entry.pending"
      fi
      exec 9>"$queue/lock"
      flock 9
      shopt -s nullglob
      queued=("$queue"/*.pending)
      # A NAS that nobody unlocks must not fill the system disk. The oldest
      # alerts name the cause and the newest the current state.
      excess=$(( ''${#queued[@]} - 500 ))
      if (( excess > 0 )); then
        echo "The alert queue is full; $excess alerts from its middle are dropped." >&2
        rm -f -- "''${queued[@]:250:excess}"
        queued=("''${queued[@]:0:250}" "''${queued[@]:250+excess}")
      fi

      if [[ ! -r "$password_file" || ! -r "$topic_file" ]]; then
        # nas-alert-pending runs when ntfy starts after the unlock.
        echo "The NAS is locked; the alert is sent after the unlock." >&2
        exit 0
      fi

      password="$(cat "$password_file")"
      topic="$(cat "$topic_file")"
      [[ -n "$password" && -n "$topic" ]] || {
        echo "ntfy runtime credentials are empty; alert was not sent." >&2
        exit 1
      }
      # curl reads a quoted value with backslash escapes.
      password="''${password//\\/\\\\}"
      password="''${password//\"/\\\"}"

      curl_config="$(mktemp /run/nas-alert-curl.XXXXXX)"
      cleanup() {
        rm -f -- "$curl_config"
        unset password topic
      }
      trap cleanup EXIT HUP INT TERM
      chmod 0600 "$curl_config"
      cat > "$curl_config" <<CURL_CONFIG
url = "http://127.0.0.1:${toString cfg.observability.ntfy.port}/$topic"
user = "admin:$password"
output = "/dev/null"
write-out = "%{http_code}"
silent
show-error
max-time = 15
CURL_CONFIG
      for pending in "''${queued[@]}"; do
        IFS= read -r title < "$pending"
        status="$(tail -n +2 "$pending" | curl --config "$curl_config" \
          --header "Title: $title" \
          --header "Tags: warning" \
          --data-binary @-)" || status=000
        case "$status" in
          2??) ;;
          400 | 413 | 422)
            # ntfy never accepts this message, and it must not hold back the others.
            echo "ntfy refused an alert (HTTP $status): $title" >&2
            ;;
          *)
            echo "ntfy did not accept the alert (HTTP $status); it stays queued." >&2
            [[ "''${1:-}" == --flush ]] || systemctl start --no-block nas-alert-pending.service
            exit 1
            ;;
        esac
        rm -f -- "$pending"
      done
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
      pkgs.coreutils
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
    nasSanoid
    nasAlert
    nasRebuild
    nasUpdate
    nasUpdateBinary
    updateExternalProbeJson
  ;
}
