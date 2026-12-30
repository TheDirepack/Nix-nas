{ lib, pkgs, ... }:

{
  imports = [ ../installation-ready-fixture.nix ];

  networking.hostId = lib.mkForce "C1A05EED";

  nas = {
    installationReady = lib.mkForce true;
    trustedInterfaces = lib.mkForce [ "eth0" ];
  };
}
