{ lib, pkgs, ... }:

{
  imports = [ ../installation-ready-fixture.nix ];

  nas = {
    installationReady = lib.mkForce true;
    trustedInterfaces = lib.mkForce [ "eth0" ];
    zfsEncryption.enable = lib.mkForce false;
    zfsEncryption.acknowledgeUnencrypted = lib.mkForce false;
  };
}
