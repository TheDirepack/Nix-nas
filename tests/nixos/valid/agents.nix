# The MCP server is reachable only through Caddy, only where the pages of the
# administrators are, and only while the NAS is unlocked.
{ config, lib, ... }:

let
  sites = config.services.caddy.virtualHosts;
  host = config.nas.identity.publicHost;
  serves = site: lib.hasInfix "unix//run/nas-mcp.sock" sites.${site}.extraConfig;
  socket = config.systemd.sockets.nas-mcp;
in
{
  nas.mcp.enable = true;
  nas.networking.overlays = {
    guests.interface = "wg1";
    vpn = { interface = "wg0"; management = [ "console" ]; };
  };

  assertions = [
    {
      assertion = serves host && serves "${host}:1003" && !serves "${host}:1002";
      message = "agents: a network without the right console must not serve the MCP server.";
    }
    {
      assertion = socket.socketConfig.SocketMode == "0660"
        && socket.socketConfig.SocketGroup == config.services.caddy.group
        && socket.wantedBy == [ "nas-protected-services.target" ]
        && lib.elem "nas-protected-services.target" socket.partOf
        && lib.elem "nas-protected-services.target" config.systemd.services.nas-mcp.partOf;
      message = "agents: only Caddy may connect, and a lock must end the server.";
    }
  ];
}
