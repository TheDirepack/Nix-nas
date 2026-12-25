args:
let
  inherit (args)
    cfg
    cloudSyncUnit
    lib
    nasKeepass
    nasSecrets
    nasSecretsConfig
    pkgs
    shareRoot
    zfsKeyFingerprintProperty
    zfsKeyPath
  ;
  rollbackBlockers = [ "nas-syncoid" ] ++ map cloudSyncUnit (lib.attrNames cfg.cloudSync.tasks);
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

  nasZfsMountCheck = pkgs.writeShellApplication {
    name = "nas-zfs-mount-check";
    runtimeInputs = [
      pkgs.coreutils
      pkgs.findutils
      pkgs.jq
      pkgs.util-linux
    ];
    text = ''
      set -euo pipefail
      expected_root=${lib.escapeShellArg cfg.zfsRoot}
      expected_dataset=${lib.escapeShellArg cfg.zfsDataset}
      real_zfs=${pkgs.zfs}/bin/zfs
      ${lib.optionalString cfg.zfsEncryption.enable ''
      expected_key_file=${lib.escapeShellArg zfsKeyPath}
      fingerprint_property=${lib.escapeShellArg zfsKeyFingerprintProperty}
      expected_encryption=auto
      if [[ -s /var/lib/nas-setup/state.json ]]; then
        expected_encryption="$(${pkgs.jq}/bin/jq -er '.storage.encrypted | if . then "true" else "false" end' /var/lib/nas-setup/state.json)"
      fi
      ''}

      mountpoint --quiet -- "$expected_root" || {
        echo "$expected_root is not a mount point" >&2
        exit 1
      }

      mount_rows="$(findmnt --raw --noheadings --output SOURCE,FSTYPE,TARGET --target "$expected_root")"
      expected_mount_visible=false
      while read -r actual_source actual_type actual_target; do
        if [[ "$actual_source" == "$expected_dataset" && "$actual_type" == "zfs" && "$actual_target" == "$expected_root" ]]; then
          expected_mount_visible=true
          break
        fi
      done <<< "$mount_rows"
      [[ "$expected_mount_visible" == true ]] || {
        echo "$expected_root is not visibly backed by ZFS dataset '$expected_dataset': $mount_rows" >&2
        exit 1
      }

      configured_mountpoint="$("$real_zfs" get -H -o value mountpoint "$expected_dataset")"
      mounted="$("$real_zfs" get -H -o value mounted "$expected_dataset")"
      [[ "$configured_mountpoint" == "$expected_root" && "$mounted" == "yes" ]] || {
        echo "$expected_dataset must have mountpoint=$expected_root and mounted=yes" >&2
        exit 1
      }

      ${lib.optionalString cfg.zfsEncryption.enable ''
      encryption_algorithm="$($real_zfs get -H -o value encryption "$expected_dataset")"
      actual_encryption=true
      [[ "$encryption_algorithm" == off ]] && actual_encryption=false
      if [[ "$expected_encryption" != auto && "$actual_encryption" != "$expected_encryption" ]]; then
        echo "$expected_dataset encryption state does not match the reviewed first-start choice" >&2
        exit 1
      fi
      if [[ "$actual_encryption" == true ]]; then
      encryptionroot="$($real_zfs get -H -o value encryptionroot "$expected_dataset")"
      keyformat="$($real_zfs get -H -o value keyformat "$expected_dataset")"
      keylocation="$($real_zfs get -H -o value keylocation "$expected_dataset")"
      keystatus="$($real_zfs get -H -o value keystatus "$expected_dataset")"
      [[ "$encryptionroot" == "$expected_dataset" ]] || {
        echo "$expected_dataset must be its own ZFS encryption root, got '$encryptionroot'" >&2
        exit 1
      }
      [[ "$keyformat" == "hex" ]] || {
        echo "$expected_dataset must use keyformat=hex, got '$keyformat'" >&2
        exit 1
      }
      [[ "$keylocation" == "file://${zfsKeyPath}" ]] || {
        echo "$expected_dataset must use keylocation=file://${zfsKeyPath}, got '$keylocation'" >&2
        exit 1
      }
      [[ "$keystatus" == "available" ]] || {
        echo "$expected_dataset encryption key is not loaded" >&2
        exit 1
      }
      stored_fingerprint="$($real_zfs get -H -o value "$fingerprint_property" "$expected_dataset")"
      staged_fingerprint="$(sha256sum "$expected_key_file" | cut -d ' ' -f1)"
      [[ "$stored_fingerprint" == "$staged_fingerprint" ]] || {
        echo "$expected_dataset does not match the KeePassXC-staged ZFS key fingerprint" >&2
        exit 1
      }
      fi
      ''}
    '';
  };

  zfsConfig = builtins.toJSON {
    Pool = cfg.zfsPool;
    Dataset = cfg.zfsDataset;
    Mountpoint = cfg.zfsRoot;
    Algorithm = cfg.zfsEncryption.algorithm;
    Encryption = cfg.zfsEncryption.enable;
    KeyFile = zfsKeyPath;
    FingerprintProperty = zfsKeyFingerprintProperty;
    ZFS = "${pkgs.zfs}/bin/zfs";
    Zpool = "${pkgs.zfs}/bin/zpool";
    Systemctl = "${pkgs.systemd}/bin/systemctl";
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

  zfsCommand = name: classes: ''
    export PATH=/run/wrappers/bin:$PATH
    export NAS_ZFS_CONFIG=${lib.escapeShellArg zfsConfig}
    export NAS_ZFS_EXISTING=${lib.escapeShellArg existingDatasets}
    export NAS_SECRETS_CONFIG=${nasSecretsConfig}
    ${lib.optionalString (classes != [ ]) ''
      ${lib.optionalString (name == "nas-zfs-create-encrypted-dataset") ''
        # The first-start worker holds the flock across its root transient storage unit.
        if (( EUID == 0 )) && [[ "''${NAS_SETUP_ALLOW_ROOT:-}" == 1 ]]; then
          exec ${nasKeepass}/bin/nas-zfs ${name} "$@"
        fi
      ''}
      exec /run/current-system/sw/bin/nas-operation-run --action ${name} \
        ${lib.concatMapStringsSep " " (class: "--class ${class}") classes} --forward-termination -- \
        ${nasKeepass}/bin/nas-zfs ${name} "$@"
    ''}
    ${lib.optionalString (classes == [ ]) ''
      exec ${nasKeepass}/bin/nas-zfs ${name} "$@"
    ''}
  '';

  # Activation holds the flock while waiting for this systemd oneshot.
  nasZfsUnlock = pkgs.writeShellApplication {
    name = "nas-zfs-unlock";
    text = zfsCommand "nas-zfs-unlock" [ ];
  };
  nasZfsMountExisting = pkgs.writeShellApplication {
    name = "nas-zfs-mount-existing";
    text = zfsCommand "nas-zfs-mount-existing" [ ];
  };
  nasZfsLock = pkgs.writeShellApplication {
    name = "nas-zfs-lock";
    text = zfsCommand "nas-zfs-lock" [ "storage" "runtime" "secrets" ];
  };
  nasZfsCreateEncryptedDataset = pkgs.writeShellApplication {
    name = "nas-zfs-create-encrypted-dataset";
    runtimeInputs = [ pkgs.keepassxc ];
    text = zfsCommand "nas-zfs-create-encrypted-dataset" [ "storage" "secrets" ];
  };
  nasZfsExportRecoveryKey = pkgs.writeShellApplication {
    name = "nas-zfs-export-recovery-key";
    runtimeInputs = [ pkgs.keepassxc ];
    text = zfsCommand "nas-zfs-export-recovery-key" [ "storage" "secrets" ];
  };

in
{
  inherit
    zfsCockpitWrapper
    cockpitZfsPlugin
    nasZfsMountCheck
    nasZfsUnlock
    nasZfsLock
    nasZfsMountExisting
    nasZfsCreateEncryptedDataset
    nasZfsExportRecoveryKey
  ;
}
