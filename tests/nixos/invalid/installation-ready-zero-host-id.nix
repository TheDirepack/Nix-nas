{ lib, pkgs, ... }:

{
  imports = [ ../installation-ready-fixture.nix ];

  networking.hostId = lib.mkForce "00000000";

  nas = {
    installationReady = lib.mkForce true;
    trustedInterfaces = lib.mkForce [ "eth0" ];
    zfsEncryption.acknowledgeUnencrypted = lib.mkForce true;
  };
}
