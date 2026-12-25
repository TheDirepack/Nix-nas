{ config, lib, pkgs, ... }:

let
  policy = builtins.fromJSON config.environment.etc."nas-control/backup-policy.json".text;
  job = config.systemd.services."hangar-backup@";
  timer = config.systemd.timers."hangar-backup@";
  secrets = config.systemd.services.nas-backup-secrets;
  verify = config.systemd.services.nas-backup-restore-verify;
  hangar = lib.findFirst (plugin: plugin.pname or "" == "hangar") null config.services.cockpit.plugins;
  readyJob = config.systemd.tmpfiles.settings."10-nas-hangar"."/etc/hangar/jobs/nas.json";
  protected = "nas-protected-services.target";
  emptyMount = path: lib.any
    (mount: mount.where == path && mount.type == "tmpfs" && lib.elem "ro" (lib.splitString "," mount.options))
    config.systemd.mounts;
in
{
  nas.backup.enable = lib.mkOverride 10 true; # module-consumer.nix forces it off

  assertions = [
    {
      assertion = hangar != null && lib.elem pkgs.restic hangar.cockpitPath && lib.elem pkgs.rclone hangar.cockpitPath;
      message = "backup fixture: Hangar must be a page of Cockpit and find restic and rclone.";
    }
    {
      assertion =
        lib.elem "/etc/hangar/units" config.boot.extraSystemdUnitPaths
        && job.overrideStrategy == "asDropin"
        && timer.overrideStrategy == "asDropin";
      message = "backup fixture: Hangar writes the units of the jobs, and Nix adds only a drop-in.";
    }
    {
      # Requires or BindsTo on the target would start it while the NAS is locked.
      assertion =
        lib.elem protected job.requisite
        && lib.elem protected job.partOf
        && lib.elem protected timer.partOf
        && !(lib.elem protected (job.requires ++ job.wants ++ job.bindsTo))
        && lib.elem "nas-backup-secrets.service" job.requires;
      message = "backup fixture: a job must run only while the NAS is unlocked, and must never unlock it.";
    }
    {
      assertion =
        lib.head job.serviceConfig.ExecStart == ""
        && lib.hasInfix "/nas-operation-run --backup -- " (lib.last job.serviceConfig.ExecStart)
        && job.onFailure == config.systemd.services.nas-backup-restore-verify.onFailure;
      message = "backup fixture: a job must hold the lock of the backups and report a failure.";
    }
    {
      assertion =
        emptyMount "/etc/hangar/repos"
        && emptyMount "/root/.config/rclone"
        && secrets.unitConfig.ConditionPathExists == "/run/nas-secret-runtime/live/ready"
        && lib.elem protected secrets.partOf;
      message = "backup fixture: a locked NAS must have no place for the secrets of a repository.";
    }
    {
      # C copies the file only once: afterwards it belongs to Hangar's page.
      assertion = readyJob ? C && lib.length (lib.attrNames readyJob) == 1;
      message = "backup fixture: Nix must not write to a job that exists.";
    }
    {
      assertion =
        policy.enabled
        && policy.restoreVerification
        && policy.hangarConfiguration == "/etc/hangar"
        && lib.hasSuffix "-nas-backup-status-start-restore-verify" (toString (lib.head verify.serviceConfig.ExecStartPre))
        && lib.hasSuffix "-nas-backup-status-record-restore-verify" (toString (lib.head verify.serviceConfig.ExecStopPost));
      message = "backup fixture: the status must read the records of Hangar and of the restore check.";
    }
  ];
}
