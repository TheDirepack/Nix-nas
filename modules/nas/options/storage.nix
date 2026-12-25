{ lib, ... }:

{
  options.nas = {
    storageBackend = lib.mkOption {
      type = lib.types.enum [ "zfs" ];
      default = "zfs";
      description = "What stores the data of the NAS pool. Setup refuses disks and layouts that the backend cannot use.";
    };
    zfsRoot = lib.mkOption {
      type = lib.types.strMatching "^/[^[:space:]]*$";
      default = "/tank";
      description = "Mount point of the dedicated ZFS dataset containing NAS shares.";
    };
    zfsPool = lib.mkOption {
      # zpool reserves names that also name a vdev type.
      type = lib.types.addCheck (lib.types.strMatching "^[A-Za-z][A-Za-z0-9_.:-]{0,127}$") (
        name:
        name != "log"
        && !(lib.any (prefix: lib.hasPrefix prefix name) [
          "mirror"
          "raidz"
          "draid"
          "spare"
        ])
      );
      default = "tank";
      description = "ZFS pool imported for the NAS.";
    };
    zfsDataset = lib.mkOption {
      type = lib.types.strMatching "^[A-Za-z][A-Za-z0-9_.:-]*(/[A-Za-z0-9][A-Za-z0-9_.:-]*)+$";
      default = "tank/nas";
      description = "Child ZFS dataset recursively managed by Sanoid and mounted at nas.zfsRoot.";
    };
    zfsImportAtBoot = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Import nas.zfsPool at boot after the pool has been created and verified.";
    };
    zfsTrimEnable = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Enable scheduled zpool trim only when every relevant pool device supports TRIM.";
    };
    zfsEncryption = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Unlock nas.zfsDataset with a ZFS native-encryption key stored in the configured KeePassXC database.";
      };
      algorithm = lib.mkOption {
        type = lib.types.enum [ "aes-256-gcm" "aes-192-gcm" "aes-128-gcm" ];
        default = "aes-256-gcm";
        description = "ZFS native-encryption algorithm used when creating the managed encryption root.";
      };
    };
    existingDatasets = lib.mkOption {
      default = { };
      example = lib.literalExpression ''{ media.dataset = "tank/media"; }'';
      description = ''
        Datasets of nas.zfsPool that another system made, by the name of the
        folder that shows them in <nas.zfsRoot>/shares. The NAS mounts them and
        the datasets below them there and changes neither their data nor their
        properties. It mounts no other dataset. One whose key is not loaded stays
        away until you run `zfs load-key` and restart nas-existing-datasets.service.
      '';
      type = lib.types.attrsOf (lib.types.submodule {
        options = {
          dataset = lib.mkOption {
            type = lib.types.strMatching "^[A-Za-z][A-Za-z0-9_.:-]*(/[A-Za-z0-9][A-Za-z0-9_.:-]*)*$";
            example = "tank/media";
            description = "Dataset in nas.zfsPool, outside nas.zfsDataset.";
          };
          snapshots = lib.mkOption {
            type = lib.types.bool;
            default = true;
            description = "Take and expire snapshots on the schedule of nas.zfsDataset. Snapshots of another program stay.";
          };
        };
      });
    };
    zfsReplication = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Replicate nas.zfsDataset and its child datasets with Syncoid.";
      };
      target = lib.mkOption {
        type = lib.types.strMatching "^$|^[^-[:space:]][^[:space:]]*$";
        default = "";
        example = "backup@backup-nas:tank/replicas/nas";
        description = "Syncoid destination dataset, either local or [[user@]host:]dataset.";
      };
      recursive = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Replicate child datasets recursively.";
      };
      useExistingSnapshots = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Transfer Sanoid-created snapshots without creating an additional Syncoid snapshot.";
      };
      onCalendar = lib.mkOption {
        type = lib.types.str;
        default = "daily";
        description = "systemd calendar expression for ZFS replication.";
      };
      extraArgs = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ ];
        example = [ "--compress=zstd-fast" "--source-bwlimit=100m" ];
        description = "Additional reviewed Syncoid arguments. Source and target are appended automatically.";
      };
    };
  };
}
