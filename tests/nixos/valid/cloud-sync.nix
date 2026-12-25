# What a task may reach is decided by its unit.
{ config, lib, ... }:

let
  inherit (config.systemd) services timers;
  mirror = services.nas-cloud-sync-photos.serviceConfig;
  pull = services.nas-cloud-sync-inbox.serviceConfig;
  target = [ "nas-protected-services.target" ];
in
{
  nas.cloudSync.tasks = {
    photos = { direction = "mirror"; folder = "family/photos"; remote = "secret:photos"; };
    inbox = { direction = "pull"; folder = "in 100%"; remote = "cloud:inbox"; onCalendar = "hourly"; };
  };

  assertions = [
    {
      assertion = mirror.ReadWritePaths == [ ] && mirror.User != "copyparty" && mirror.ProtectSystem == "strict"
        && lib.elem "/tank:ro" mirror.TemporaryFileSystem && mirror.BindReadOnlyPaths == [ "/tank/shares" ];
      message = "cloud sync: a task that sends files must have no writable folder and see nothing else of the pool.";
    }
    {
      assertion = pull.ReadWritePaths == [ "\"-/tank/shares/in 100%%\"" ] && pull.User == "copyparty";
      message = "cloud sync: a pull must write only into its own folder, as the user of the shares.";
    }
    {
      assertion = timers.nas-cloud-sync-inbox.partOf == target && timers.nas-cloud-sync-inbox.wantedBy == target
        && timers.nas-cloud-sync-inbox.timerConfig.OnCalendar == "hourly"
        && services.nas-cloud-sync-inbox.partOf == target
        && services.nas-cloud-sync-inbox.unitConfig.AssertPathExists == "/run/nas-secret-runtime/live/ready";
      message = "cloud sync: a task must run only while the NAS is unlocked and stop with it.";
    }
    {
      assertion = lib.hasInfix "/cloud-sync/rclone-config" mirror.LoadCredential
        && !(lib.hasInfix "/cloud-sync/rclone-config" config.environment.etc."nas-control/cloud-sync.json".text);
      message = "cloud sync: the credentials come from the vault through systemd.";
    }
  ];
}
