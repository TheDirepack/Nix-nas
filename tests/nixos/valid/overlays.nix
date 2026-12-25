# A network beside the LAN reaches no page of the appliance that it does not name.
{ config, lib, ... }:

let
  sites = config.services.caddy.virtualHosts;
  host = config.nas.identity.publicHost;
  platform = builtins.fromJSON config.environment.etc."nas-control/platform-capabilities.json".text;
  serves = site: page: lib.hasInfix "path /${page} /${page}/*" sites.${site}.extraConfig;
in
{
  nas.networking.overlays = {
    guests.interface = "wg1";
    vpn = { interface = "wg0"; management = [ "ssh" "console" ]; };
  };

  assertions = [
    {
      assertion = platform.networks == {
        guests = { zone = "nas-net2"; id = 2; ssh = false; console = false; };
        vpn = { zone = "nas-net3"; id = 3; ssh = true; console = true; };
      };
      message = "overlays: the applications and the firewall must learn the zone and the rights of each network.";
    }
    {
      assertion = serves host "cockpit" && serves "${host}:1003" "cockpit" && !serves "${host}:1002" "cockpit"
        && !lib.hasInfix "/setup/api" sites."${host}:1002".extraConfig
        && !lib.hasInfix "/setup/api" sites."${host}:1003".extraConfig
        && lib.all (site: lib.hasInfix "import nas_v2_managed_paths" sites.${site}.extraConfig) [ host "${host}:1002" "${host}:1003" ];
      message = "overlays: only a network with the right console serves the pages of administrators, and none serves the setup.";
    }
  ];
}
