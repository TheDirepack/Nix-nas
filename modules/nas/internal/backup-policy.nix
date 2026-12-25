# What the backup needs at evaluation time, and the policy that
# nas-backup-status reads. The repositories belong to Hangar: only the running
# system knows them, and its health check says where they are.
{ lib, requireIndependentCopy ? true }:
cfg:
let
  backup = cfg.backup;
in
{
  assertions = [
    {
      assertion = !cfg.installationReady || !requireIndependentCopy || backup.enable || cfg.zfsReplication.enable;
      message = "installationReady requires nas.backup.enable or ZFS replication.";
    }
    {
      assertion = !backup.enable || lib.hasPrefix "/" cfg.secrets.keepassDatabase;
      message = "nas.backup.enable requires an absolute nas.secrets.keepassDatabase.";
    }
  ];

  runtime = {
    schemaVersion = 1;
    enabled = backup.enable;
    # Hangar has these paths in its code.
    hangarConfiguration = "/etc/hangar";
    hangarState = "/var/lib/hangar/state";
    rcloneConfiguration = "/root/.config/rclone/rclone.conf";
    sourceTree = "/run/nas-backup/tree";
    replicationTarget = lib.optionalString cfg.zfsReplication.enable cfg.zfsReplication.target;
    restoreVerification = backup.enable && backup.restoreVerification.enable;
    zfsPool = cfg.zfsPool;
    zfsRoot = cfg.zfsRoot;
    recordDirectory = "/var/lib/nas-backup/status";
    # Names the ZFS snapshots that a run made, so it must survive a power cut.
    runtimeState = "/var/lib/nas-backup/runtime-state.json";
  };
}
