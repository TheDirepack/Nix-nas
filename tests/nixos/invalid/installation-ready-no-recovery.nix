{ lib, pkgs, ... }:

{
  imports = [ ../installation-ready-fixture.nix ];

  users.users.admin.openssh.authorizedKeys.keys = lib.mkForce [ ];

  nas = {
    installationReady = lib.mkForce true;
    trustedInterfaces = lib.mkForce [ "eth0" ];
    zfsEncryption.acknowledgeUnencrypted = lib.mkForce true;
  };
}
