{ lib, ... }:

{
  options.nas = {
    alerting.enable = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Continuously evaluate VictoriaMetrics rules with vmalert and deliver notifications through the hardened NAS alert router and optional native ntfy server.";
    };

    backup = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = ''
          Install Hangar, the backup page of Cockpit, with a ready job for the
          boot files, the configuration and the state of the services. The job
          runs after an administrator chose its repository in Hangar.
        '';
      };
      stagingPath = lib.mkOption {
        type = lib.types.strMatching "^/.*";
        default = "/var/lib/nas-backup/staging";
        description = "Disk-backed private directory used for consistent copies of the databases while a backup runs.";
      };
      stagingMinFreeBytes = lib.mkOption {
        type = lib.types.ints.positive;
        default = 1073741824;
        description = "Minimum free bytes required on the backup staging filesystem before snapshot preparation.";
      };
      restoreVerification = {
        enable = lib.mkOption {
          type = lib.types.bool;
          default = true;
          description = "Periodically restore the latest backup into isolated scratch storage and validate PostgreSQL, SQLite, XML, and required state files.";
        };
        onCalendar = lib.mkOption {
          type = lib.types.str;
          default = "monthly";
          description = "systemd calendar expression for isolated backup restore verification.";
        };
        targetPath = lib.mkOption {
          type = lib.types.strMatching "^/.*";
          default = "/var/lib/nas-backup/restore-verify";
          description = "Disk-backed scratch directory used only for isolated restore verification.";
        };
      };
    };

    autoUpdate = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Schedule the guarded nas-update check/build workflow. This does not activate an update unless nas.autoUpdate.apply is also true.";
      };
      onCalendar = lib.mkOption {
        type = lib.types.str;
        default = "Mon 03:00";
        description = "systemd calendar expression for automatic update checks/builds.";
      };
      apply = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Automatically activate the exact reviewed checkout after successful build and health checks. When false, scheduled runs validate/fetch/build only and leave the active system unchanged. Requires nas.update.externalProbeCommand.";
      };
    };

    update.allowedSigners = lib.mkOption {
      type = lib.types.listOf lib.types.singleLineStr;
      default = [ ];
      example = [ "maintainer@example.org ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA..." ];
      description = ''
        SSH public keys that may sign an update, one ssh-keygen ALLOWED SIGNERS
        line each. When set, nas-update --sync accepts a fetched revision only if
        one of these keys signed the commit or a tag on it. While this is empty,
        anyone who can push to the upstream branch can change this appliance.
      '';
    };

    update.externalProbeCommand = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      example = lib.literalExpression ''[ "''${pkgs.openssh}/bin/ssh" "-o" "BatchMode=yes" "probe@monitor.lan" "check-nas-reachability" ]'';
      description = ''
        Independent management reachability probe that nas-update runs, as an
        argument vector without a shell, after a candidate generation passes
        local health checks and again after it becomes persistent. A nonzero
        exit rolls the update back. The command must confirm that the NAS
        management path is reachable from outside this host, for example by
        asking a second machine to load the NAS sign-in page.

        The first element must be an absolute executable path. Arguments are
        stored in the Nix store and the process environment, so they must not
        contain credentials; let the probe read secrets from its own private file.

        While this is empty, persistent deployment is unavailable: Cockpit
        disables Apply, nas-update --apply refuses before building, and
        nas.autoUpdate.apply cannot be enabled. Only an administrator on the
        recovery plane may use nas-update --apply --allow-local-health-only.
      '';
    };
  };
}
