# The VPN clients run only while the NAS is unlocked, open nothing themselves and
# never see the keys of each other.
{ config, lib, ... }:

let
  inherit (config.systemd) services;
  tunnels = [ services.tailscaled services.netbird ];
  target = [ "nas-protected-services.target" ];
  client = config.services.netbird.clients.netbird;
in
{
  nas.remoteAccess = {
    tailscale = { enable = true; controlServer = "https://vpn.example.net"; };
    netbird.enable = true;
  };
  nas.networking.overlays.tailscale.management = [ "ssh" ];

  assertions = [
    {
      assertion = lib.all (unit: unit.wantedBy == target && unit.partOf == target
        && unit.unitConfig.AssertPathExists == "/run/nas-secret-runtime/live/ready"
        && lib.elem "nas-storage-mount-guard.service" unit.requires) tunnels;
      message = "remote-access: a tunnel must exist only while the NAS is unlocked.";
    }
    {
      assertion = config.nas.networking.overlays.tailscale.interface == "tailscale0"
        && config.nas.networking.overlays.netbird == { interface = "wt0"; management = [ ]; }
        && config.networking.firewall.allowedUDPPorts == [ ]
        && lib.elem "--netfilter-mode=off" config.services.tailscale.extraSetFlags
        && lib.elem "--ssh=false" config.services.tailscale.extraSetFlags;
      message = "remote-access: the zones of the NAS decide what is open to a VPN.";
    }
    {
      assertion = builtins.fromJSON config.environment.etc."nas-control/lan-management.json".text == { interfaces = [ "tailscale0" ]; };
      message = "remote-access: only a network with SSH may replace the LAN.";
    }
    {
      assertion = services.netbird.serviceConfig.User == "netbird"
        && client.environment.NB_FORCE_USERSPACE_FIREWALL == "true"
        && client.config.DisableServerRoutes && !client.config.ServerSSHAllowed
        && client.config.ManagementURL == { Scheme = "https"; Host = "api.netbird.io:443"; };
      message = "remote-access: NetBird must not change the firewall of the NAS.";
    }
  ];
}
