{ lib, pkgs, ... }:

{
  imports = [ ../installation-ready-fixture.nix ];

  nas = {
    installationReady = lib.mkForce true;
    trustedInterfaces = lib.mkForce [ ];
    zfsEncryption.acknowledgeUnencrypted = lib.mkForce true;
  };
}
