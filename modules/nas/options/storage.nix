{ lib, ... }:

{
  options.nas = {
    storageRoot = lib.mkOption {
      type = lib.types.strMatching "^/[^[:space:]]*$";
      default = "/tank";
      description = "Where the pool of the NAS is mounted. Setup chooses the pool itself.";
    };
    zfsTrimEnable = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Enable scheduled zpool trim only when every relevant pool device supports TRIM.";
    };
    existingDatasets = lib.mkOption {
      default = { };
      example = lib.literalExpression ''{ media.dataset = "tank/media"; }'';
      description = ''
        Datasets of the pool of the NAS that another system made, by the name of the
        folder that shows them in <nas.storageRoot>/shares. The NAS mounts them and
        the datasets below them there and changes neither their data nor their
        properties. It mounts no other dataset. One whose key is not loaded stays
        away until you run `zfs load-key` and restart nas-existing-datasets.service.
      '';
      type = lib.types.attrsOf (lib.types.submodule {
        options = {
          dataset = lib.mkOption {
            type = lib.types.strMatching "^[A-Za-z][A-Za-z0-9_.:-]*(/[A-Za-z0-9][A-Za-z0-9_.:-]*)*$";
            example = "tank/media";
            description = "Dataset in the pool of the NAS, outside the dataset that the NAS uses itself.";
          };
          snapshots = lib.mkOption {
            type = lib.types.bool;
            default = true;
            description = "Take and expire snapshots on the schedule of the NAS. Snapshots of another program stay.";
          };
        };
      });
    };
    zfsReplication = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Replicate the dataset of the NAS and its child datasets with Syncoid.";
      };
      target = lib.mkOption {
        type = lib.types.strMatching "^$|^[^-[:space:]][^[:space:]]*$";
        default = "";
        example = "backup@backup-nas:tank/replicas/nas";
        description = "Syncoid destination dataset, either in another local pool or [[user@]host:]dataset.";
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
