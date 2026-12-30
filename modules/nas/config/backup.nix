{ config, lib, pkgs, utils, nasInternal, ... }:

# The backup of the appliance. Hangar runs it: its page and its files own the
# repositories, the jobs and their schedules. This module owns what surrounds a
# run: the files with the secrets, the prepared data, the limits of the units,
# and the check of a restored backup. See docs/development/adr-0007-hangar.md.
let
  inherit (nasInternal)
    controlPlaneAuthentikDir
    cfg
    copypartyDataDir
    copypartyUserConfigDir
    failureAlert
    hangar
    nasBackupStatus
    nasPrograms
    recordBackupRun
    secretRoot
    storageChoiceFile
    storageDefaults
    storageToolPath
    syncthingConfigDir
    vaultwardenBackupDir
    vaultwardenDataDir
  ;
  backupPolicy = import ../internal/backup-policy.nix { inherit lib; } cfg;
  inherit (backupPolicy) runtime;
  repositories = "${runtime.hangarConfiguration}/repos";
  remotes = dirOf runtime.rcloneConfiguration;
  buddies = "${runtime.hangarConfiguration}/buddy";
  secretDirectories = [ repositories remotes buddies ];
  # systemd looks here first, so the page needs no writable /etc/systemd/system.
  unitDirectory = "${runtime.hangarConfiguration}/units";
  secretsDatabase = "/var/lib/nas-control-plane/backup-secrets/NAS-backup.kdbx";
  secretsUnit = "nas-backup-secrets.service";
  protectedTarget = "nas-protected-services.target";
  guardMounts = map (path: "${utils.escapeSystemdPath path}.mount") secretDirectories;

  hangarBuddy = "${hangar}/libexec/hangar-buddy";
  # The units that hangar-buddy writes, from the door inwards. Those of the timers come
  # first, because they can open the door again.
  buddyUnits = [
    "hangar-buddy-watch.timer" "hangar-buddy-watch.service" "hangar-buddy-code.timer" "hangar-buddy-code.service"
    "hangar-buddy-door.socket" "hangar-buddy-door.service" "hangar-buddy-server.socket" "hangar-buddy-server.service"
    "hangar-buddy-arrived.path" "hangar-buddy-arrived.service"
  ];
  # The lock also has to stop them when nas-buddy-backup.service has failed: its
  # ExecStop does not run then, and the timer goes on trying.
  buddyTerms = {
    overrideStrategy = "asDropin";
    partOf = [ protectedTarget ];
  };
  # Hangar shows its warnings on its page. Each new one is an alert as well. It is known
  # by its code, because the text can hold a number that changes.
  buddyAlert = pkgs.writeShellApplication {
    name = "nas-buddy-alert";
    runtimeInputs = [ pkgs.coreutils pkgs.gnugrep pkgs.jq ];
    text = ''
      told=/run/nas-buddy-alert/told
      now="$(${hangarBuddy} status | jq -r '
        [ (.alerts[]?), (.partners[]? | . as $buddy | .alerts[]? | .code = $buddy.id + "/" + .code | .text = $buddy.name + ": " + .text) ]
        | map(select(.level == "danger" or .level == "warning")) | unique_by(.code) | .[] | [ .code, .text ] | @tsv')"
      touch "$told"
      while IFS=$'\t' read -r code text; do
        if [[ -n "$code" ]] && ! grep -Fxq -- "$code" "$told"; then
          ${nasInternal.nasAlert}/bin/nas-alert "Buddy Backup" "$text"
        fi
      done <<<"$now"
      cut -f 1 <<<"$now" >"$told"
    '';
  };

  resticCache = "/var/cache/hangar/restic";
  runnerPath = [ hangar pkgs.coreutils pkgs.bash pkgs.systemd pkgs.podman ] ++ hangar.cockpitPath;
  runnerEnvironment = {
    HOME = "/root";
    RCLONE_CONFIG = runtime.rcloneConfiguration;
  };

  backupStage = cfg.backup.stagingPath;
  authentikArtifact = "${backupStage}/authentik-database";
  copypartyArtifact = "${backupStage}/copyparty-databases";
  vaultwardenArtifact = "${backupStage}/vaultwarden-data";
  monitoringArtifact = "${backupStage}/monitoring-databases";
  monitoringDatabases =
    lib.optional (cfg.observability.enable && cfg.observability.grafana.enable) config.services.grafana.settings.database.path
    # systemd keeps the state of a dynamic user behind a link.
    ++ lib.optional cfg.observability.ntfy.enable (
      lib.replaceStrings [ "/var/lib/ntfy-sh/" ] [ "/var/lib/private/ntfy-sh/" ] config.services.ntfy-sh.settings.auth-file
    );
  # Consistent copies of the appliance's own databases, made before each run.
  databaseDumps = [
    { unit = "nas-backup-authentik-dump.service"; artifact = authentikArtifact; }
    { unit = "nas-backup-copyparty-dump.service"; artifact = copypartyArtifact; }
  ] ++ lib.optional (monitoringDatabases != [ ])
    { unit = "nas-backup-monitoring-dump.service"; artifact = monitoringArtifact; }
  ++ lib.optional cfg.vaultwarden.enable
    {
      unit = "backup-vaultwarden.service";
      artifact = vaultwardenArtifact;
      database = "${vaultwardenDataDir}/db.sqlite3";
    };
  applicationInventory = "/run/nas-control/backup-resources.json";
  preparedPaths = "/run/nas-control/backup-paths.json";
  backupInventoryCopy = "${backupStage}/applications.json";
  controlStateBundle = "${backupStage}/control-state.tar.gz";
  recoverySet = "${backupStage}/recovery-set.json";
  backupFailures = "${backupStage}/failures";
  restoreVerifyPath = cfg.backup.restoreVerification.targetPath;

  authentikDump = pkgs.writeShellScript "nas-backup-authentik-dump" ''
    set -euo pipefail
    artifact=${lib.escapeShellArg authentikArtifact}
    install -d -m 0700 "$artifact"
    temporary="$artifact/.database.pgdump.$$"
    trap 'rm -f "$temporary"' EXIT
    ${pkgs.util-linux}/bin/runuser -u postgres -- \
      ${config.services.postgresql.package}/bin/pg_dump --format=custom authentik \
      > "$temporary"
    chmod 0600 "$temporary"
    mv -f "$temporary" "$artifact/database.pgdump"
    trap - EXIT
  '';

  # A copy of a database file that is being written can be torn, so SQLite makes
  # the copy. The folders belong to services, so root follows no link in the path.
  sqliteDump = artifact: sources: pkgs.writeShellScript "${baseNameOf artifact}-dump" ''
    set -euo pipefail
    artifact=${lib.escapeShellArg artifact}
    install -d -m 0700 "$artifact"
    ${pkgs.findutils}/bin/find "$artifact" -mindepth 1 -maxdepth 1 -exec rm -rf -- {} +
    umask 077
    cd -- "$artifact"
    for source in ${lib.escapeShellArgs sources}; do
      if [ -f "$source" ]; then
        name="$(basename -- "$source")"
        ${pkgs.sqlite}/bin/sqlite3 -batch -bail -readonly -nofollow -init /dev/null -cmd ".timeout 10000" \
          -- "$source" ".backup $name"
        chmod 0600 "$name"
      else
        echo "$source does not exist, so the backup has no copy of it." >&2
      fi
    done
    echo "SQLite copies" > .complete
  '';
  copypartyDump = sqliteDump copypartyArtifact (map (name: "${copypartyDataDir}/copyparty/${name}") [ "shares.db" "sessions.db" ]);
  monitoringDump = sqliteDump monitoringArtifact monitoringDatabases;

  startDump = dump: ''
    ${pkgs.systemd}/bin/systemctl start ${dump.unit} \
      || echo ${lib.escapeShellArg "${dump.unit} failed"} >> ${lib.escapeShellArg backupFailures}
  '';

  applicationCleanup = lib.escapeShellArgs [
    "${nasPrograms}/bin/nas-v2"
    "backup-cleanup"
    "--paths"
    preparedPaths
    "--state"
    runtime.runtimeState
    "--staging-root"
    backupStage
    "--storage-tools"
    storageToolPath
    "--systemctl"
    "${pkgs.systemd}/bin/systemctl"
  ];
  removeTree = "${nasPrograms}/bin/nas-v2 backup-tree --remove --root ${lib.escapeShellArg runtime.sourceTree}";

  recoveryPaths = [
    "/boot"
    "/etc/machine-id"
    "/etc/ssh"
    "/var/lib/nixos"
    cfg.configurationDir
    cfg.machineDir
    cfg.secrets.keepassDatabase
    "/var/lib/nas-first-start"
    "/var/lib/caddy"
    "/var/lib/authentik"
    copypartyUserConfigDir
    "${cfg.storageRoot}/nas-control"
    "/var/lib/nas-identity-sync"
    "/var/lib/nas-setup"
    (dirOf storageChoiceFile)
    # The recovery login of the documented installation.
    "/var/lib/nas/recovery-password-hash"
  ]
  ++ lib.optional cfg.power.ups.enable cfg.power.ups.passwordFile
  ++ lib.optionals cfg.networking.enable [
    "/etc/NetworkManager/system-connections"
  ]
  ++ lib.optionals (cfg.networking.enable && cfg.networking.firewall.enable) [
    "/var/lib/nas-firewall"
  ]
  ++ lib.optionals (cfg.observability.enable && cfg.observability.grafana.enable) [
    "/var/lib/grafana"
  ]
  ++ lib.optionals cfg.observability.ntfy.enable [
    "/var/lib/ntfy-sh"
  ]
  # The identity of the NAS in a VPN: a used setup key cannot enrol it again.
  ++ lib.optional (cfg.remoteAccess.netbird.enable || cfg.remoteAccess.tailscale.enable) "${cfg.storageRoot}/remote-access"
  ++ lib.optional cfg.syncthing.enable syncthingConfigDir
  ++ lib.optional (cfg.secrets.keepassKeyFile != null) cfg.secrets.keepassKeyFile
  # Hangar's own configuration. Its secrets are in the database.
  ++ [ "/etc/hangar/jobs" "/etc/hangar/units" "/etc/hangar/config.json" secretsDatabase ]
  # The restore check compares the backup with its own lists.
  ++ [ backupInventoryCopy controlStateBundle recoverySet ]
  ++ map (dump: dump.artifact) databaseDumps;

  prepareTree = pkgs.writeShellScript "nas-backup-tree-prepare" ''
    set -euo pipefail
    backup_stage=${lib.escapeShellArg backupStage}
    failures=${lib.escapeShellArg backupFailures}
    test ! -L "$backup_stage"
    install -d -m 0700 "$backup_stage"
    # One broken part must not stop the backup of the rest. Each failure is
    # listed here, and the last hook of the job then reports it.
    : > "$failures"
    # A power cut leaves the snapshots of the interrupted run.
    ${removeTree}
    ${applicationCleanup} \
      || echo "The snapshots or dumps of an earlier run could not be removed" >> "$failures"
    # Without the KeePass database nothing else can be opened.
    [[ -s ${lib.escapeShellArg cfg.secrets.keepassDatabase} ]] \
      || echo ${lib.escapeShellArg "${cfg.secrets.keepassDatabase} is missing"} >> "$failures"
    available=$(${pkgs.coreutils}/bin/df --output=avail -B1 "$backup_stage" | ${pkgs.coreutils}/bin/tail -n 1 | ${pkgs.coreutils}/bin/tr -d "[:space:]")
    [[ "$available" =~ ^[0-9]+$ && "$available" -ge ${toString cfg.backup.stagingMinFreeBytes} ]] || { echo "Insufficient free space in $backup_stage" >&2; exit 1; }

    ${lib.concatMapStringsSep "\n" (dump: ''
    rm -rf ${lib.escapeShellArg dump.artifact}
    install -d -m 0700 ${lib.escapeShellArg dump.artifact}
    ${if dump ? database then ''
    if [[ -e ${lib.escapeShellArg dump.database} ]]; then
      ${startDump dump}
    else
      echo "The application was never used" > ${lib.escapeShellArg "${dump.artifact}/.empty"}
    fi
    '' else startDump dump}
    '') databaseDumps}

    # Take the snapshots and run the dump jobs that applications declare in
    # the V2 desired state, and list their places.
    rm -f ${lib.escapeShellArg backupInventoryCopy}
    [[ ! -e ${lib.escapeShellArg applicationInventory} ]] \
      || install -m 0600 ${lib.escapeShellArg applicationInventory} ${lib.escapeShellArg backupInventoryCopy}
    install -m 0600 /dev/null ${lib.escapeShellArg preparedPaths}
    ${nasPrograms}/bin/nas-v2 backup-prepare \
      --inventory ${lib.escapeShellArg applicationInventory} \
      --paths ${lib.escapeShellArg preparedPaths} \
      --state ${lib.escapeShellArg runtime.runtimeState} \
      --staging-root ${lib.escapeShellArg backupStage} \
      --storage-tools ${lib.escapeShellArg storageToolPath} \
      --systemctl ${pkgs.systemd}/bin/systemctl \
      || echo "Application data; see the messages above" >> "$failures"

    # The desired state is also in the encrypted dataset, which a new host
    # cannot open at first. Another operation may hold the lock.
    rm -f ${lib.escapeShellArg controlStateBundle}
    { ${pkgs.coreutils}/bin/timeout 30m ${nasInternal.nasState}/bin/nas-state export --wait --include-sensitive ${lib.escapeShellArg controlStateBundle} \
        | ${pkgs.jq}/bin/jq -e .complete >/dev/null \
      && ${nasInternal.nasState}/bin/nas-state validate ${lib.escapeShellArg controlStateBundle} >/dev/null; } \
      || echo "The control state (nas-state)" >> "$failures"
    rm -f ${lib.escapeShellArg recoverySet}
    ${nasPrograms}/bin/nas-v2 backup-recovery-set \
      --output ${lib.escapeShellArg recoverySet} \
      --inventory ${lib.escapeShellArg applicationInventory} \
      --state ${lib.escapeShellArg runtime.runtimeState} \
      --podman ${pkgs.podman}/bin/podman \
      --host-name ${lib.escapeShellArg config.networking.hostName} \
      --host-id ${lib.escapeShellArg (toString config.networking.hostId)} \
      --version ${lib.escapeShellArg (lib.removeSuffix "\n" (builtins.readFile ../../../VERSION))} \
      --part ${lib.escapeShellArg "control-state=${controlStateBundle}"} \
      ${lib.concatMapStringsSep " " (dump: "--part ${lib.escapeShellArg "${baseNameOf dump.artifact}=${dump.artifact}"}") databaseDumps} \
      --live ${lib.escapeShellArg "keepass-database=${cfg.secrets.keepassDatabase}"} \
      --live ${lib.escapeShellArg "backup-secrets=${secretsDatabase}"} \
      || echo "The recovery set; see the messages above" >> "$failures"
    ${nasPrograms}/bin/nas-v2 backup-tree --root ${lib.escapeShellArg runtime.sourceTree} \
      --paths ${lib.escapeShellArg preparedPaths} ${lib.escapeShellArgs recoveryPaths} \
      || echo "Some directories; see the messages above" >> "$failures"
  '';

  removePrepared = pkgs.writeShellScript "nas-backup-tree-remove" ''
    set -euo pipefail
    status=0
    # A snapshot stays busy while the tree shows it.
    ${removeTree}
    ${applicationCleanup} || status=$?
    # The dumps are plain copies of private data.
    rm -rf ${lib.escapeShellArg backupStage}
    exit "$status"
  '';

  # The hooks of the job. A job of the administrator that stores the same data,
  # for example in a second place, uses the same three commands.
  treeCommand = pkgs.writeShellApplication {
    name = "nas-backup-tree";
    runtimeInputs = [ pkgs.coreutils pkgs.systemd pkgs.util-linux ];
    text = ''
      job=''${HANGAR_JOB:?this command runs as a hook of a Hangar job}
      directory=${lib.escapeShellArg (dirOf runtime.sourceTree)}
      install -d -m 0700 "$directory"
      exec 9> "$directory/lock"
      owner() { cat "$directory/owner" 2>/dev/null || true; }
      case "''${1:-}" in
      prepare)
        # Two jobs cannot use the tree at once: each run starts with fresh dumps.
        while flock 9; do
          other=$(owner)
          if [[ -z "$other" || "$other" == "$job" ]] \
            || [[ "$(systemctl show --property=ActiveState --value "hangar-backup@$other.service")" != *activating ]]; then
            break
          fi
          flock -u 9
          echo "Waiting for the backup job $other"
          sleep 10
        done
        printf '%s\n' "$job" > "$directory/owner"
        flock -u 9
        # The unit lives on when this job is killed, and then cleans up.
        systemctl restart nas-backup-tree.service || {
          echo "The data for the backup could not be prepared; see journalctl -u nas-backup-tree.service" >&2
          exit 1
        }
        ;;
      check)
        [[ -s ${lib.escapeShellArg backupFailures} ]] || exit 0
        echo "The backup was stored, but it is incomplete:" >&2
        cat ${lib.escapeShellArg backupFailures} >&2
        exit 1
        ;;
      release)
        flock 9
        [[ "$(owner)" == "$job" ]] || exit 0
        rm -f "$directory/owner"
        # A lock of the NAS stops the tree after this job, so do not wait for it.
        systemctl stop --no-block nas-backup-tree.service
        ;;
      *)
        echo "usage: nas-backup-tree {prepare|check|release}" >&2
        exit 2
        ;;
      esac
    '';
  };

  # Hangar's page owns the file after this first copy. It has no repository, so
  # it does nothing until the administrator chooses one.
  readyJob = pkgs.writeText "hangar-job-nas.json" (builtins.toJSON {
    id = "nas";
    name = "NAS";
    repo = "";
    enabled = false;
    sources = [
      {
        id = "main";
        kind = "filesystem";
        paths = [ runtime.sourceTree ];
        oneFileSystem = false;
        # The snapshots of the NAS on Btrfs are in the storage itself.
        excludes = map (name: ".snapshots/${name}*") [ "autosnap_" "manual-" "nas-v2-restic-" "sync-" ];
      }
    ];
    retention = {
      daily = 14;
      weekly = 8;
      monthly = 12;
      yearly = 3;
    };
    schedule.calendar = "daily";
    hooks = {
      pre = "/run/current-system/sw/bin/nas-backup-tree prepare";
      post = "/run/current-system/sw/bin/nas-backup-tree check";
    };
  });

  verifyRestore = pkgs.writeShellApplication {
    name = "nas-backup-restore-verify";
    runtimeInputs = [ hangar nasBackupStatus pkgs.coreutils pkgs.jq ] ++ hangar.cockpitPath;
    text = ''
      # A lock of the NAS stops this check without a result.
      trap 'exit 130' TERM
      verify_root=${lib.escapeShellArg restoreVerifyPath}
      trap 'rm -rf "$verify_root"' EXIT
      host=${lib.escapeShellArg config.networking.hostName}
      tree=${lib.escapeShellArg runtime.sourceTree}

      # The repository can hold other hosts, and the restore must not fill the
      # disk that also carries PostgreSQL and the KeePass database.
      verify() (
        set -euo pipefail
        restore_root="$verify_root/restored"
        rm -rf "$verify_root"
        install -d -m 0711 "$verify_root"
        install -d -m 0700 "$restore_root"
        plan=$(${hangar}/libexec/hangar-run "$1" --print-plan)
        value() { jq -er --arg name "$1" '.backup | .[index($name) + 1]' <<< "$plan"; }
        RESTIC_PASSWORD_FILE=$(value --password-file)
        export RESTIC_PASSWORD_FILE RESTIC_CACHE_DIR=${resticCache}
        # RESTIC_REPOSITORY as well: the plan hides a login in it. The loader refuses an
        # address that Restic could not parse, because Restic would print it here.
        exec {repository_env}< <(${hangar}/libexec/repository-environment "${repositories}/$(jq -er .repo "${runtime.hangarConfiguration}/jobs/$1.json").json")
        repository_loader=$!
        mapfile -d "" -t repository_variables <&"$repository_env"
        exec {repository_env}<&-
        wait "$repository_loader"
        for entry in "''${repository_variables[@]}"; do
          export "''${entry?}"
        done
        available=$(df --output=avail -B1 "$verify_root" | tail -n 1 | tr -d "[:space:]")
        needed=$(restic --retry-lock 6h stats latest --host "$host" --path "$tree" --mode restore-size --json | jq -er .total_size)
        if ! [[ "$available" =~ ^[0-9]+$ && "$needed" =~ ^[0-9]+$ ]] \
          || (( available < needed + ${toString cfg.backup.stagingMinFreeBytes} )); then
          echo "Insufficient free space in $verify_root: $available bytes are free, the backup needs $needed" >&2
          exit 1
        fi
        restic --retry-lock 6h restore "latest:$tree" --host "$host" --path "$tree" --target "$restore_root"
        [[ -d "$restore_root"${lib.escapeShellArg controlPlaneAuthentikDir} ]]
        [[ -s "$restore_root"${lib.escapeShellArg cfg.secrets.keepassDatabase} ]]

        # Check the restored database copies and every resource that applications
        # declare; ordinary files are only checked for their presence.
        ${nasPrograms}/bin/nas-v2 backup-verify \
          --inventory "$restore_root"${lib.escapeShellArg backupInventoryCopy} \
          --restore-root "$restore_root" \
          --recovery-set "$restore_root"${lib.escapeShellArg recoverySet} \
          ${lib.concatMapStringsSep " " (dump: "--dump ${lib.escapeShellArg dump.artifact}") databaseDumps} \
          --sqlite ${pkgs.sqlite}/bin/sqlite3 \
          --pg-restore ${config.services.postgresql.package}/bin/pg_restore

        # The compatibility link /var/lib/nas-control does not count.
        [[ -d "$restore_root"${lib.escapeShellArg "${cfg.storageRoot}/nas-control"} ]]
      )

      mapfile -t jobs < <(nas-backup-status jobs)
      if (( ''${#jobs[@]} == 0 )); then
        echo "No enabled job of Hangar stores the data of the NAS." >&2
        exit 1
      fi
      status=0
      for job in "''${jobs[@]}"; do
        echo "Restoring the latest backup of the job $job"
        # Not in a condition: that would switch off errexit in the function.
        set +e
        verify "$job"
        result=$?
        set -e
        if (( result != 0 )); then
          echo "The latest backup of the job $job is not usable" >&2
          status=1
        fi
      done
      exit "$status"
    '';
  };
in
{
  config = lib.mkMerge [
    {
      environment.etc."nas-control/backup-policy.json".text = builtins.toJSON runtime;
      environment.systemPackages = [ nasBackupStatus ];

      systemd.services.nas-backup-authentik-dump = {
        description = "Create a consistent copy of the Authentik database";
        requires = [ "postgresql-setup.service" ];
        after = [ "postgresql-setup.service" ];
        serviceConfig = {
          Type = "oneshot";
          ExecStart = authentikDump;
          UMask = "0077";
        };
      };

      systemd.services.nas-backup-copyparty-dump = {
        description = "Create consistent copies of the CopyParty databases";
        path = [ pkgs.coreutils ];
        serviceConfig = {
          Type = "oneshot";
          ExecStart = copypartyDump;
          UMask = "0077";
        };
      };

      systemd.services.nas-backup-monitoring-dump = lib.mkIf (monitoringDatabases != [ ]) {
        description = "Create consistent copies of the databases of Grafana and ntfy";
        path = [ pkgs.coreutils ];
        serviceConfig = {
          Type = "oneshot";
          ExecStart = monitoringDump;
          UMask = "0077";
        };
      };

      # Runs as part of the backup instead of on the schedule of nixpkgs.
      systemd.services.backup-vaultwarden = lib.mkIf cfg.vaultwarden.enable {
        wantedBy = lib.mkOverride 90 [ ];
        requires = [ "nas-storage-mount-guard.service" ];
        after = [ "nas-storage-mount-guard.service" ];
        unitConfig.RequiresMountsFor = [ cfg.storageRoot vaultwardenDataDir ];
        serviceConfig = {
          # Expose only this job's artifact to the unprivileged upstream worker.
          BindPaths = [ (lib.escapeShellArg "${vaultwardenArtifact}:${vaultwardenBackupDir}") ];
          ExecStartPre = "+${pkgs.coreutils}/bin/chown --no-dereference vaultwarden:vaultwarden ${lib.escapeShellArg vaultwardenArtifact}";
          ExecStartPost = "${pkgs.coreutils}/bin/test -s ${vaultwardenBackupDir}/db.sqlite3";
          UMask = "0077";
        };
      };
      systemd.timers.backup-vaultwarden = lib.mkIf cfg.vaultwarden.enable {
        wantedBy = lib.mkOverride 90 [ ];
      };
    }
    (lib.mkIf cfg.backup.enable {
      services.cockpit.plugins = [ hangar ];
      environment.systemPackages = [ treeCommand ] ++ hangar.cockpitPath;
      environment.etc."hangar/installed-version".text = hangar.version + "\n";
      # The page runs rclone in the session of Cockpit, which has another home.
      systemd.services.nas-cockpit-sso.environment.RCLONE_CONFIG = runtime.rcloneConfiguration;
      boot.extraSystemdUnitPaths = [ unitDirectory ];
      boot.kernelModules = [ "fuse" ];

      systemd.tmpfiles.settings."10-nas-hangar" = {
        # A hook or a dump command can hold a password.
        "${runtime.hangarConfiguration}/jobs".d = { mode = "0700"; };
        ${unitDirectory}.d = { mode = "0755"; };
        ${dirOf runtime.hangarState}.d = { mode = "0755"; };
        ${runtime.hangarState}.d = { mode = "0755"; };
        "/var/cache/hangar".d = { mode = "0700"; };
        ${resticCache}.d = { mode = "0700"; };
        "${runtime.hangarConfiguration}/jobs/nas.json".C = { mode = "0644"; argument = "${readyJob}"; };
      };

      # What is below the secrets while the NAS is locked: nothing, and no place
      # to write to. So a secret never lands on the system disk.
      systemd.mounts = map (where: {
        inherit where;
        what = "tmpfs";
        type = "tmpfs";
        options = "ro,mode=0700,size=4k,nosuid,nodev,noexec";
        description = "Empty directory below the secrets of the backups at ${where}";
        wantedBy = [ "local-fs.target" ];
      }) secretDirectories;

      systemd.services.nas-backup-secrets = {
        description = "Show the secrets of the backups while the NAS is unlocked";
        wantedBy = [ protectedTarget ];
        partOf = [ protectedTarget ];
        requires = guardMounts;
        after = guardMounts;
        onFailure = failureAlert;
        restartIfChanged = true;
        unitConfig.ConditionPathExists = "${secretRoot}/ready";
        # A lasting fault alerts once, after the last attempt.
        startLimitIntervalSec = 300;
        startLimitBurst = 5;
        path = [ pkgs.keepassxc ];
        environment.HOME = "/run/nas-backup-secrets";
        serviceConfig = {
          Type = "notify";
          ExecStartPre = "${nasPrograms}/bin/nas-backup-secrets detach ${toString secretDirectories}";
          ExecStart = "${nasPrograms}/bin/nas-backup-secrets serve ${secretsDatabase} ${toString secretDirectories}";
          ExecStopPost = "${nasPrograms}/bin/nas-backup-secrets detach ${toString secretDirectories}";
          LoadCredential = "backup-secrets-key:${secretRoot}/backup/secrets-key";
          StateDirectory = "nas-control-plane/backup-secrets";
          StateDirectoryMode = "0700";
          RuntimeDirectory = "nas-backup-secrets";
          RuntimeDirectoryMode = "0700";
          UMask = "0077";
          Restart = "on-failure";
          RestartSec = "5s";
          RestartMode = "direct";
          # The mounts must reach every program of the host. Each setting that
          # gives this unit a mount namespace of its own would hide them.
          CapabilityBoundingSet = [ "CAP_SYS_ADMIN" ];
          NoNewPrivileges = true;
          DevicePolicy = "closed";
          DeviceAllow = [ "/dev/fuse rw" ];
          RestrictAddressFamilies = [ "AF_UNIX" ];
          IPAddressDeny = "any";
          RestrictNamespaces = true;
          RestrictRealtime = true;
          LockPersonality = true;
          MemoryDenyWriteExecute = true;
          SystemCallArchitectures = "native";
          SystemCallFilter = [ "@system-service" "@mount" ];
          LimitCORE = 0;
          MemorySwapMax = 0;
          MemoryMax = "512M";
          TasksMax = 64;
        };
      };

      # Shows the prepared data while a job uses it.
      systemd.services.nas-backup-tree = {
        description = "Prepare the data of the NAS for a backup";
        partOf = [ protectedTarget ];
        # Not the reconciler: an application that cannot start must not stop the
        # backup of the others.
        wants = [ "postgresql-setup.service" ];
        after = [ "postgresql-setup.service" "nas-managed-services-reconcile.service" ];
        restartIfChanged = false;
        unitConfig = {
          RequiresMountsFor = [ backupStage ];
          # Several jobs can follow each other at once.
          StartLimitIntervalSec = 0;
        };
        path = [ pkgs.coreutils ];
        environment = storageDefaults;
        serviceConfig = {
          Type = "oneshot";
          RemainAfterExit = true;
          EnvironmentFile = "-${storageChoiceFile}";
          ExecStart = prepareTree;
          ExecStopPost = removePrepared;
          UMask = "0077";
          TimeoutStartSec = "infinity";
          TimeoutStopSec = "15min";
        };
      };

      systemd.services.nas-backup-awake = {
        description = "Keep the NAS awake while a backup runs";
        unitConfig.StopWhenUnneeded = true;
        restartIfChanged = false;
        serviceConfig.ExecStart = "${pkgs.systemd}/bin/systemd-inhibit --mode=block --what=sleep --who=Hangar --why=Backup ${pkgs.coreutils}/bin/sleep infinity";
      };

      # Hangar writes the unit of each job; these are our terms for all of them.
      systemd.services."hangar-backup@" = {
        overrideStrategy = "asDropin";
        restartIfChanged = false;
        partOf = [ protectedTarget ];
        requisite = [ protectedTarget ];
        requires = [ secretsUnit ];
        wants = [ "nas-backup-awake.service" ];
        after = [ protectedTarget secretsUnit "nas-backup-tree.service" "nas-backup-awake.service" ];
        onFailure = failureAlert;
        path = runnerPath ++ [ treeCommand ];
        environment = runnerEnvironment // {
          HANGAR_JOB = "%i";
          HANGAR_RESTIC_STOP_WAIT = "840";
        };
        serviceConfig = {
          # The lock keeps an update, a restore and a setup apart from the run.
          ExecStart = [
            ""
            "${nasPrograms}/bin/nas-operation-run --backup -- ${hangar}/libexec/hangar-run %i"
          ];
          ExecStopPost = "${treeCommand}/bin/nas-backup-tree release";
          # A stop lets restic remove its lock. That is no failure. Units that an older
          # Hangar wrote also list 3, which was a cleanup that failed.
          KillMode = "mixed";
          TimeoutStopSec = "15min";
          SuccessExitStatus = [ "" 130 ];
        };
      };
      # Keeps the copies of others. hangar-buddy opens a port only once a buddy or a
      # pairing code exists, and this opens and closes it with the NAS.
      users.groups.hangar-buddy = { };
      users.users.hangar-buddy = {
        description = "Serves the backups of buddies";
        isSystemUser = true;
        group = "hangar-buddy";
      };
      systemd.services.nas-buddy-backup = {
        description = "Accept the backups of buddies while the NAS is unlocked";
        wantedBy = [ protectedTarget ];
        partOf = [ protectedTarget ];
        requires = [ secretsUnit "nas-storage-mount-guard.service" ];
        after = [ secretsUnit "nas-storage-mount-guard.service" ];
        onFailure = failureAlert;
        serviceConfig = {
          Type = "oneshot";
          RemainAfterExit = true;
          # It writes the units again, so they never name an old version. If it fails, the
          # alert says so, and hangar-buddy-watch.timer tries again.
          ExecStart = "${hangarBuddy} apply";
          ExecStop = "-${pkgs.systemd}/bin/systemctl stop ${toString buddyUnits}";
        };
      };
      systemd.sockets.hangar-buddy-door = buddyTerms;
      systemd.sockets.hangar-buddy-server = buddyTerms;
      systemd.paths.hangar-buddy-arrived = buddyTerms;
      systemd.timers.hangar-buddy-watch = buddyTerms;
      systemd.timers.hangar-buddy-code = buddyTerms;
      systemd.services.hangar-buddy-door = buddyTerms // { restartIfChanged = false; };
      systemd.services.hangar-buddy-arrived = buddyTerms // { restartIfChanged = false; };
      systemd.services.hangar-buddy-code = buddyTerms // { restartIfChanged = false; };
      systemd.services.hangar-buddy-server = buddyTerms // {
        restartIfChanged = false;
        onFailure = failureAlert;
      };
      systemd.services.hangar-buddy-watch = buddyTerms // {
        restartIfChanged = false;
        onFailure = failureAlert;
        serviceConfig = lib.optionalAttrs cfg.alerting.enable {
          RuntimeDirectory = "nas-buddy-alert";
          RuntimeDirectoryPreserve = true;
          ExecStartPost = "${buddyAlert}/bin/nas-buddy-alert";
        };
      };

      systemd.timers."hangar-backup@" = {
        overrideStrategy = "asDropin";
        partOf = [ protectedTarget ];
      };
    })
    (lib.mkIf (cfg.backup.enable && cfg.backup.restoreVerification.enable) {
      systemd.services.nas-backup-restore-verify = {
        description = "Restore and validate the latest NAS recovery backup in isolation";
        restartIfChanged = false;
        onFailure = failureAlert;
        partOf = [ protectedTarget ];
        requires = [ secretsUnit ];
        after = [ secretsUnit "network-online.target" ];
        wants = [ "network-online.target" ];
        unitConfig.RequiresMountsFor = [ restoreVerifyPath ];
        environment = runnerEnvironment;
        serviceConfig = {
          Type = "oneshot";
          Nice = 15;
          IOSchedulingClass = "idle";
          TimeoutStartSec = "6h";
          SuccessExitStatus = 130;
          UMask = "0077";
          ExecStartPre = [ (recordBackupRun "start" "restore-verify") ];
          ExecStart = "${verifyRestore}/bin/nas-backup-restore-verify";
          ExecStopPost = [ (recordBackupRun "record" "restore-verify") ];
        };
      };
    })
  ];
}
