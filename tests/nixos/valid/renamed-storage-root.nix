# A configuration from before the storage backends names the folder of the pool
# nas.zfsRoot. An update must build it unchanged.
{ config, lib, ... }:
{
  nas.zfsRoot = "/vault";
  assertions = [
    {
      assertion = config.nas.storageRoot == "/vault";
      message = "nas.zfsRoot must still set nas.storageRoot.";
    }
    {
      assertion = let
        scrub = config.systemd.services.nas-storage-scrub;
        timer = config.systemd.timers.nas-storage-scrub;
      in !config.services.zfs.autoScrub.enable
        && scrub.unitConfig.AssertPathIsMountPoint == "/vault"
        && lib.hasSuffix "/bin/nas-storage scrub" scrub.serviceConfig.ExecStart
        && scrub.partOf == [ "nas-protected-services.target" ]
        && lib.elem "nas-protected-services.target" scrub.after
        && timer.timerConfig.Persistent
        && timer.timerConfig.OnCalendar == "Sun *-*-1..7 03:00";
      message = "The protected NAS scrub timer must dispatch to the selected storage backend.";
    }
  ];
}
