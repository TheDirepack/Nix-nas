{ lib, pkgs, ... }:

{
  imports = [ ../installation-ready-fixture.nix ];

  networking.hostId = lib.mkForce "4b327644";

  nas = {
    installationReady = lib.mkForce true;
    trustedInterfaces = lib.mkForce [ "eth0" ];
  };
}
