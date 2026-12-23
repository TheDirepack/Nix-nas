{ config, lib, pkgs, ... }:

let
  cfg = config.nas;
  profilePath = pkgs.writeText "nas-resticprofile.json" (builtins.toJSON {
    version = "1";
    # resticprofile 0.31.0 has no --restic-binary command-line flag; the binary
    # path is read only from the global configuration section.
    global = {
      "restic-binary" = "${pkgs.restic}/bin/restic";
    };
    "nas-boot-system" = {
      # This local lock covers the complete backup/check/retention chain in
      # addition to Restic's repository lock.  schedules.nix is the
      # one schedule authority; resticprofile is deliberately not scheduled.
      # The monthly restore check also locks the repository.
      "retry-lock" = "1h";
      lock = "/run/restic-backups-nas-boot-system/resticprofile.lock";
      backup = {
        "files-from" = [ "/run/restic-backups-nas-boot-system/includes" ];
        # V2 snapshot mount paths carry unique snapshot names. Selecting the
        # parent by hostname and this stable profile tag prevents the path
        # list from fragmenting parent selection between runs.
        "group-by" = "host,tags";
        tag = [ "nas-boot-system" ];
        "check-after" = true;
      };
      retention = {
        # Match backup's stable identity, not ephemeral ZFS snapshot paths.
        "group-by" = "host,tags";
        # Tag-filtered retention never expires untagged snapshots; migrate
        # existing snapshots before enabling this filter:
        # docs/src/admin/backups.md#migrating-pre-tag-restic-snapshots
        tag = true;
        # A repository that refuses deletion is pruned by another machine.
        "after-backup" = cfg.backup.prune;
        "before-backup" = false;
        prune = true;
        "keep-daily" = 14;
        "keep-weekly" = 8;
        "keep-monthly" = 12;
        "keep-yearly" = 3;
      };
      check = {
        "read-data-subset" = "1%";
      };
    };
  });
in
{
  config = lib.mkIf cfg.backup.enable {
    environment.systemPackages = [ pkgs.resticprofile ];

    # Keep the NixOS Restic module's useful native preStart/postStop plumbing:
    # it initializes the repository, materializes the static+V2 files-from
    # list, and invokes the NAS-specific ZFS/native-dump prepare/cleanup hooks.
    # Replace only its generic Restic command chain (backup, unlock,
    # forget/prune, check) with resticprofile.
    systemd.services.restic-backups-nas-boot-system.serviceConfig.ExecStart = lib.mkForce [
      "${pkgs.resticprofile}/bin/resticprofile --config ${profilePath} nas-boot-system.backup"
    ];
  };
}
