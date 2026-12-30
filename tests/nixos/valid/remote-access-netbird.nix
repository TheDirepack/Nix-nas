{ config, lib, ... }:

let
  unit = config.systemd.services.netbird;
  target = [ "nas-protected-services.target" ];
  client = config.services.netbird.clients.netbird;
in
{
  nas.remoteAccess.netbird.enable = true;
  assertions = [
    {
      assertion = unit.wantedBy == target && unit.partOf == target
        && unit.unitConfig.AssertPathExists == "/run/nas-secret-runtime/live/ready"
        && lib.elem "nas-storage-mount-guard.service" unit.requires
        && !config.services.tailscale.enable;
      message = "remote-access: only the selected client should run while the NAS is unlocked.";
    }
    {
      assertion = config.nas.networking.overlays.netbird == { interface = "wt0"; management = [ ]; }
        && config.networking.firewall.allowedUDPPorts == [ ]
        && unit.serviceConfig.User == "netbird"
        && client.environment.NB_FORCE_USERSPACE_FIREWALL == "true"
        && client.config.DisableServerRoutes && !client.config.ServerSSHAllowed
        && client.config.ManagementURL == { Scheme = "https"; Host = "api.netbird.io:443"; };
      message = "remote-access: NetBird must not change the firewall of the NAS.";
    }
  ];
}
