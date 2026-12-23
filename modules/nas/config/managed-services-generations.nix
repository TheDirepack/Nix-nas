{ lib, ... }:

{
  config = {
    systemd.tmpfiles.rules = [
      "d /run/nas-control/generations 0755 root root -"
    ];

    # The applied link selects the generation of the last successful apply.
    # Identity follows it and not the generation that is still being tried: an
    # edit that fails must not delete the groups of an application, because the
    # rollback cannot bring their members back.
    systemd.paths.nas-managed-services-authentik-reconcile.pathConfig = lib.mkForce {
      PathChanged = "/run/nas-control/applied";
      Unit = "nas-managed-services-authentik-reconcile.service";
    };

    # Native per-route systemd sockets replaced the authorization-free Python
    # wake HTTP service. Caddy authenticates first and then connects directly to
    # the generated activation socket.
    systemd.services.caddy.requires = lib.mkOverride 900 [ "nas-caddy-bootstrap.service" ];
  };
}
