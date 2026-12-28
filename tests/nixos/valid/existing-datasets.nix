# Only the listed datasets of an existing pool are mounted and get snapshots.
{ config, lib, nasInternal, ... }:

let
  unit = config.systemd.services.nas-existing-datasets;
in
{
  nas.existingDatasets = {
    media.dataset = "tank/media";
    "old backups" = { dataset = "tank/backups"; snapshots = false; };
  };

  assertions = [
    {
      assertion = lib.elem "copyparty.service" unit.before && unit.partOf == [ "nas-protected-services.target" ]
        && !config.systemd.services.zfs-mount.enable;
      message = "existing datasets: they appear before the shares are served, and ZFS mounts no other dataset by itself.";
    }
    {
      assertion = lib.elem "tank/media" (builtins.fromJSON (builtins.unsafeDiscardStringContext nasInternal.storageTools)).SnapshotExisting;
      message = "existing datasets: snapshots follow the choice of the operator.";
    }
  ];
}
