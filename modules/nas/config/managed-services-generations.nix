{ lib, ... }:

{
  config = {
    systemd.tmpfiles.rules = [
      "d /run/nas-control/generations 0755 root root -"
    ];

    # The settled link selects the last generation that no rollback can take
    # back. Identity follows it: an edit that fails must not delete the groups of
    # an application, because the rollback cannot bring their members back.
    systemd.paths.nas-managed-services-authentik-reconcile.pathConfig = lib.mkForce {
      PathChanged = "/run/nas-control/settled";
      Unit = "nas-managed-services-authentik-reconcile.service";
    };
  };
}
