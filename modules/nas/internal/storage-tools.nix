args:
let
  inherit (args)
    cfg
    cloudSyncUnit
    lib
    nasPrograms
    nasSecrets
    nasSecretsConfig
    pkgs
    shareRoot
    zfsKeyFingerprintProperty
    storageKeyPath
    storageChoice
  ;
  rollbackBlockers = [ "nas-storage-replication" ] ++ map cloudSyncUnit (lib.attrNames cfg.cloudSync.tasks);
  zfsCockpitWrapper = pkgs.writeShellApplication {
    name = "zfs";
    runtimeInputs = [
      pkgs.coreutils
      pkgs.openssl
      pkgs.systemd
    ];
    text = ''
      set -euo pipefail
      real_zfs=${pkgs.zfs}/bin/zfs

      if [[ "''${1:-}" != "rollback" ]] || (( $# < 2 )); then
        exec "$real_zfs" "$@"
      fi

      source_snapshot="''${!#}"
      # An update, a restore or a backup must not run on data that is rolled back.
      # Class state excludes a backup. The others take no lock.
      blockers=(${lib.concatMapStringsSep " " (unit: "${unit}.service") rollbackBlockers})
      for unit in "''${blockers[@]}"; do
        if [[ "$(systemctl show --property=ActiveState --value "$unit")" == activating ]]; then
          echo "Refusing the rollback while $unit runs." >&2
          exit 1
        fi
      done
      if /run/current-system/sw/bin/nas-operation-run --action zfs-rollback --class storage --class runtime --class state -- \
        "$real_zfs" "$@"; then
        :
      else
        rollback_status=$?
        exit "$rollback_status"
      fi

      if [[ "$source_snapshot" != *@* ]]; then
        echo "WARNING: rollback completed, but no post-restore marker was created because the source snapshot was not identifiable." >&2
        exit 0
      fi

      dataset="''${source_snapshot%@*}"
      source_name="''${source_snapshot#*@}"
      safe_source="$(printf '%s' "$source_name" | tr -cs 'A-Za-z0-9._-' '-' | cut -c1-80)"
      if ! timestamp="$(date -u +%Y%m%dT%H%M%S%NZ)"; then
        echo "WARNING: rollback completed, but generating the marker timestamp failed." >&2
        exit 0
      fi
      if ! suffix="$(openssl rand -hex 3)"; then
        echo "WARNING: rollback completed, but generating the marker suffix failed." >&2
        exit 0
      fi
      marker="''${dataset}@restored-''${safe_source}-''${timestamp}-''${suffix}"

      if ! "$real_zfs" snapshot \
        -o "org.nixos:restore-source=$source_snapshot" \
        "$marker"; then
        echo "WARNING: rollback completed successfully, but creating post-restore marker '$marker' failed." >&2
        exit 0
      fi

      printf 'Created post-restore marker: %s\n' "$marker"
    '';
  };

  cockpitZfsPlugin = pkgs.cockpit-zfs.overrideAttrs (old: {
    passthru = (old.passthru or { }) // {
      # Override only the rollback command with the checkpoint wrapper.
      cockpitPath =
        [ zfsCockpitWrapper ]
        ++ lib.filter (package: package != pkgs.zfs) (old.passthru.cockpitPath or [ ]);
    };
  });

  storageConfig = builtins.toJSON {
    Mountpoint = cfg.storageRoot;
    KeyFile = storageKeyPath;
    FingerprintProperty = zfsKeyFingerprintProperty;
    ZFS = "${pkgs.zfs}/bin/zfs";
    Zpool = "${pkgs.zfs}/bin/zpool";
    Btrfs = "${pkgs.btrfs-progs}/bin/btrfs";
    Cryptsetup = "${pkgs.cryptsetup}/bin/cryptsetup";
    Mount = "${pkgs.util-linux}/bin/mount";
    Umount = "${pkgs.util-linux}/bin/umount";
    Blkid = "${pkgs.util-linux}/bin/blkid";
    MountpointTool = "${pkgs.util-linux}/bin/mountpoint";
    NasSecrets = "${nasSecrets}/bin/nas-secrets";
    ID = "${pkgs.coreutils}/bin/id";
    Mktemp = "${pkgs.coreutils}/bin/mktemp";
    Install = "${pkgs.coreutils}/bin/install";
    Remove = "${pkgs.coreutils}/bin/rm";
  };

  existingDatasets = builtins.toJSON (lib.mapAttrsToList (name: entry: {
    Dataset = entry.dataset;
    Target = "${shareRoot}/${name}";
  }) cfg.existingDatasets);

  # What the commands of the storage need beside the choice of the operator.
  # Sanoid takes, expires and checks the scheduled snapshots, and Syncoid
  # replicates; only the ZFS backend of nas-storage runs them. btrbk does both
  # for Btrfs, with the same retention (btrbkPolicy in btrfs_btrbk.go).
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
  };
  sanoidTemplate = pkgs.writeText "sanoid-template.conf" (lib.generators.toINI { } {
    template_production = sanoidPolicy;
  });
  syncoidArgs =
    # A raw stream stays encrypted on the target. For an unencrypted dataset it
    # only keeps the blocks compressed.
    [ "--sendoptions=w" ]
    ++ lib.optional cfg.zfsReplication.recursive "--recursive"
    ++ lib.optional cfg.zfsReplication.useExistingSnapshots "--no-sync-snap"
    ++ cfg.zfsReplication.extraArgs;
  storageTools = builtins.toJSON {
    Root = cfg.storageRoot;
    KeyFile = storageKeyPath;
    SetupState = "/var/lib/nas-setup/state.json";
    FingerprintProperty = zfsKeyFingerprintProperty;
    Sanoid = "${pkgs.sanoid}/bin/sanoid";
    SanoidTemplate = "${sanoidTemplate}";
    SanoidCacheDir = "/var/cache/nas-storage-snapshots";
    SanoidRunDir = "/run/nas-storage-snapshots";
    SnapshotExisting = lib.catAttrs "dataset"
      (lib.filter (entry: entry.snapshots) (lib.attrValues cfg.existingDatasets));
    Syncoid = "${pkgs.sanoid}/bin/syncoid";
    SyncoidArgs = syncoidArgs;
    Btrfs = "${pkgs.btrfs-progs}/bin/btrfs";
    Btrbk = "${pkgs.btrbk}/bin/btrbk";
    Cryptsetup = "${pkgs.cryptsetup}/bin/cryptsetup";
    Blkid = "${pkgs.util-linux}/bin/blkid";
    Findmnt = "${pkgs.util-linux}/bin/findmnt";
    Mount = "${pkgs.util-linux}/bin/mount";
    HeaderBackupDir = "/var/lib/nas-storage/luks-headers";
  };

  # The operation classes that a subcommand holds while it runs. The others take
  # no lock: activation holds the flock while it waits for unlock.
  operationClasses = {
    lock = [ "storage" "runtime" "secrets" ];
    create-volume = [ "storage" "secrets" ];
    export-recovery-key = [ "storage" "secrets" ];
  };
  coordinated = name: classes: ''
    ${name})
      ${lib.optionalString (name == "create-volume") ''
        # The first-start worker holds the flock across its root transient storage unit.
        if (( EUID == 0 )) && [[ "''${NAS_SETUP_ALLOW_ROOT:-}" == 1 ]]; then
          exec ${nasPrograms}/bin/nas-storage "$@"
        fi
      ''}
      exec /run/current-system/sw/bin/nas-operation-run --action nas-storage-${name} \
        ${lib.concatMapStringsSep " " (class: "--class ${class}") classes} --forward-termination -- \
        ${nasPrograms}/bin/nas-storage "$@"
      ;;
  '';

  # The one entry point to the storage of the NAS. It gives the commands the
  # choice that setup made.
  nasStorage = pkgs.writeShellApplication {
    name = "nas-storage";
    runtimeInputs = [ pkgs.btrfs-progs pkgs.coreutils pkgs.cryptsetup pkgs.keepassxc pkgs.openssh pkgs.util-linux pkgs.zfs ];
    text = ''
      export PATH=/run/wrappers/bin:$PATH
      ${storageChoice}
      NAS_STORAGE_CONFIG="$(${pkgs.jq}/bin/jq --null-input --compact-output --argjson paths ${lib.escapeShellArg storageConfig} \
        '$paths + {Backend: env.NAS_STORAGE_BACKEND, Pool: env.NAS_STORAGE_POOL, Volume: env.NAS_STORAGE_VOLUME, Cipher: env.NAS_STORAGE_CIPHER}')"
      export NAS_STORAGE_CONFIG
      export NAS_STORAGE_TOOLS=${lib.escapeShellArg storageTools}
      export NAS_ZFS_EXISTING=${lib.escapeShellArg existingDatasets}
      export NAS_SECRETS_CONFIG=${nasSecretsConfig}
      case "''${1:-}" in
      ${lib.concatStringsSep "" (lib.mapAttrsToList coordinated operationClasses)}
      *)
        exec ${nasPrograms}/bin/nas-storage "$@"
        ;;
      esac
    '';
  };

in
{
  inherit
    zfsCockpitWrapper
    cockpitZfsPlugin
    nasStorage
    storageTools
  ;
}
