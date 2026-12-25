{ lib, ... }:
{
  nas.trustedInterfaces = lib.mkForce [ "eth0" ];
  nas.networking.overlays.vpn.interface = "eth0";
}
