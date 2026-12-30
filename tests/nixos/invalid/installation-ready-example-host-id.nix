{ lib, pkgs, ... }:

{
  imports = [ ../installation-ready-fixture.nix ];

  networking.hostId = lib.mkForce "8425e349";

  nas = {
    installationReady = lib.mkForce true;
    trustedInterfaces = lib.mkForce [ "eth0" ];
  };
}
