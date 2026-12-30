{ config, lib, ... }:

let
  unit = config.systemd.services.tailscaled;
  target = [ "nas-protected-services.target" ];
in
{
  nas.remoteAccess.tailscale = { enable = true; controlServer = "https://vpn.example.net"; };
  nas.networking.overlays.tailscale.management = [ "ssh" ];

  assertions = [
    {
      assertion = unit.wantedBy == target && unit.partOf == target
        && unit.unitConfig.AssertPathExists == "/run/nas-secret-runtime/live/ready"
        && lib.elem "nas-storage-mount-guard.service" unit.requires
        && !(config.systemd.services ? netbird);
      message = "remote-access: only the selected client should run while the NAS is unlocked.";
    }
    {
      assertion = config.nas.networking.overlays.tailscale.interface == "tailscale0"
        && config.networking.firewall.allowedUDPPorts == [ ]
        && lib.elem "--netfilter-mode=off" config.services.tailscale.extraSetFlags
        && lib.elem "--ssh=false" config.services.tailscale.extraSetFlags;
      message = "remote-access: the zones of the NAS decide what is open to the VPN.";
    }
    {
      assertion = builtins.fromJSON config.environment.etc."nas-control/lan-management.json".text == { interfaces = [ "tailscale0" ]; };
      message = "remote-access: only a network with SSH may replace the LAN.";
    }
  ];
}
