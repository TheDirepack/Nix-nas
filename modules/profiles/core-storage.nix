{ lib, ... }:

{
  nas = {
    networking.enable = lib.mkDefault true;
    networking.firewall.enable = lib.mkDefault true;
  };
}
