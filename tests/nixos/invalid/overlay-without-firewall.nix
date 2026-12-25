{ lib, ... }:
{
  nas.networking.firewall.enable = lib.mkForce false;
  nas.networking.overlays.vpn.interface = "wg0";
}
