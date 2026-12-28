# Boundaries that hold because of a unit setting or a port number, which no
# running test can tell from luck.
{ config, lib, ... }:

let
  inherit (config.systemd) services sockets;
  socket = sockets.nas-cockpit-sso.socketConfig;
  gate = sockets.nas-cockpit-gate.socketConfig;
  cockpit = services.nas-cockpit-sso.serviceConfig;
  bindsLowPort = unit: lib.elem "CAP_NET_BIND_SERVICE" (lib.toList (unit.serviceConfig.AmbientCapabilities or [ ]));
  guard = config.networking.nftables.tables.nas-loopback-guard.content;
  uid = name: toString config.users.users.${name}.uid;
  admits = port: users: lib.hasInfix "tcp dport ${toString port} meta skuid != { ${lib.concatStringsSep ", " ([ "0" ] ++ map uid users)} } reject with tcp reset" guard;
  obs = config.nas.observability;
  # The units that bound the network before setup, and without V2 at all.
  networkUnits = [ services.firewalld services.nas-firewall-baseline services.nas-management-network-guard ];
  dependencies = unit: unit.requires ++ unit.requisite ++ unit.bindsTo ++ unit.wants ++ unit.after;
  waitsForV2 = unit: lib.any (lib.hasPrefix "nas-managed-services") (dependencies unit);
in
{
  nas.trustedInterfaces = lib.mkForce [ "enp1s0" ];
  nas.syncthing.enable = lib.mkForce true;
  nas.observability.enable = lib.mkForce true;
  nas.observability.grafana.enable = lib.mkForce true;
  nas.alerting.enable = lib.mkForce true;
  nas.observability.ntfy.enable = lib.mkForce true;
  nas.power.ups.enable = lib.mkForce true;

  assertions = [
    {
      assertion =
        lib.hasPrefix "admin unix//run/caddy/" config.services.caddy.globalConfig
        && services.caddy.serviceConfig.RuntimeDirectoryMode == "0700";
      message = "boundary: Caddy's admin API can rewrite every route, so it must stay on a private Unix socket.";
    }
    {
      # Forward-auth trusts whatever answers on this port.
      assertion =
        config.nas.identity.authentikOutpostPort < 1024
        && bindsLowPort services.authentik
        && bindsLowPort services.nas-authentik-proxy-outpost
        && bindsLowPort services.nas-authentik-ldap-outpost
        && bindsLowPort services.nas-authentik-proxy-basic-outpost
        && !(bindsLowPort services.authentik-worker)
        && services.nas-authentik-ldap-outpost.environment.AUTHENTIK_LISTEN__LDAP == "127.0.0.1:1018"
        && services.nas-authentik-ldap-outpost.environment.AUTHENTIK_LISTEN__LDAPS == ""
        && services.nas-authentik-ldap-outpost.serviceConfig.IPAddressAllow == "127.0.0.1"
        && sockets.nas-authentik-ldap-signin.socketConfig.ListenStream == "192.0.2.1:1018"
        && services.nas-authentik-proxy-basic-outpost.environment.AUTHENTIK_LISTEN__HTTP == "127.0.0.1:1019"
        && services.nas-authentik-proxy-basic-outpost.environment.AUTHENTIK_LISTEN__HTTPS == ""
        && services.nas-authentik-proxy-basic-outpost.serviceConfig.IPAddressAllow == "127.0.0.1";
      message = "boundary: Authentik and its outposts need privileged local listeners, never LAN listeners.";
    }
    {
      assertion =
        admits 8384 [ "caddy" "syncthing" ]
        && admits config.nas.identity.authentikOutpostPort [ "caddy" ]
        && admits 1017 [ "authentik" ]
        && admits 1019 [ "caddy" ]
        && admits obs.victoriaMetricsPort [ "caddy" "telegraf" "victoriametrics" "grafana" "vmalert-nas" ]
        && admits obs.vmalertPort [ ]
        && admits obs.alertmanagerPort [ "caddy" "vmalert-nas" ]
        && admits obs.alertNtfyBridgePort [ "alertmanager" ]
        && admits config.nas.power.ups.web.port [ "caddy" ]
        && lib.hasInfix "ip daddr 127.128.0.0/9 tcp dport 1000 meta skuid != { 0, ${uid "caddy"} } reject" guard;
      message = "boundary: loopback services without a login must refuse other local users.";
    }
    {
      assertion = lib.all (site: site.logFormat == null) (lib.attrValues config.services.caddy.virtualHosts);
      message = "boundary: the default log of a Caddy site keeps the setup capability and the ntfy login.";
    }
    {
      # Grafana believes the identity headers of whoever reaches its socket.
      assertion =
        config.services.grafana.settings.server.protocol == "socket"
        && config.services.grafana.settings.server.socket_mode == "0660"
        && services.caddy.serviceConfig.SupplementaryGroups == [ "grafana" ];
      message = "boundary: only Caddy may reach Grafana, which has no login of its own.";
    }
    {
      assertion =
        !config.systemd.sockets.cockpit.enable
        && socket.SocketUser == "root"
        && socket.SocketMode == "0600"
        && gate.SocketUser == "root"
        && gate.SocketGroup == config.services.caddy.group
        && gate.SocketMode == "0660"
        # Managed Services V2 refuses every route into this directory.
        && lib.all (lib.hasPrefix "/run/nas-cockpit-sso/") [ socket.ListenStream gate.ListenStream ]
        && cockpit.SocketBindDeny == "any";
      message = "boundary: the root Cockpit session must be reachable only by its gate, and the gate only by Caddy.";
    }
    {
      assertion =
        config.services.firewalld.settings.DefaultZone == "drop"
        && lib.subtractLists [ 22 ] config.networking.firewall.allowedTCPPorts == [ ]
        && config.networking.firewall.allowedUDPPorts == [ ]
        && lib.elem "nas-management-network-guard.service" services.caddy.requires
        && !(lib.any waitsForV2 networkUnits);
      message = "boundary: before setup only the trusted interfaces reach Caddy, whether or not Managed Services V2 ever runs.";
    }
    {
      assertion =
        services.nas-setup-api.serviceConfig.RestrictAddressFamilies == [ "AF_UNIX" ]
        && lib.elem "!/var/lib/nas-setup/state.json" services.nas-setup-api.unitConfig.ConditionPathExists;
      message = "boundary: the setup API has no network listener and is gone once setup is complete.";
    }
  ];
}
