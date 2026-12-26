# The installer image: NixOS's own minimal installation medium with the text
# dialogue of nas-installer on the first screen and the first serial port. It
# carries this repository, its flake inputs and the programs that only this
# project builds; the rest of the NAS comes from the binary cache of NixOS.
{ self, inputs, nasInternal, version }:
{ config, lib, modulesPath, pkgs, ... }:

let
  closureOf = input: [ input.outPath ] ++ lib.concatMap closureOf (lib.attrValues (input.inputs or { }));
  nasInstallerProgram = nasInternal.buildNasGoModule {
    pname = "nas-installer";
    subPackages = [ "cmd/nas-installer" ];
  };
  nasInstaller = pkgs.writeShellApplication {
    name = "nas-installer";
    runtimeInputs = with pkgs; [
      bash
      config.nix.package
      config.system.build.nixos-generate-config
      config.system.build.nixos-install
      coreutils
      dosfstools
      e2fsprogs
      git
      mkpasswd
      openssh
      parted
      systemd
      util-linux
    ];
    text = ''
      exec ${nasInstallerProgram}/bin/nas-installer ${self} https://github.com/TheDirepack/Nix-nas.git ${lib.escapeShellArg (self.rev or "")}
    '';
  };
in
{
  imports = [ "${modulesPath}/installer/cd-dvd/installation-cd-minimal.nix" ];

  networking.hostName = "nas-installer";
  image.baseName = lib.mkForce "nixos-nas-${version}-installer";
  isoImage = {
    edition = "nas";
    volumeID = "NIXOS_NAS_INSTALLER";
    prependToMenuLabel = "NixOS NAS: ";
    squashfsCompression = "zstd -Xcompression-level 19";
    storeContents = nasInternal.prebuiltPackages ++ [ self.outPath ] ++ lib.unique (lib.concatMap closureOf inputs);
  };

  # The last console is the main one. Both show the dialogue.
  boot.kernelParams = [ "console=ttyS0,115200n8" "console=tty0" ];

  # Nobody can sign in over the network, not even with an empty password.
  services.openssh.enable = lib.mkForce false;
  services.getty.autologinUser = lib.mkForce "root";
  services.getty.helpLine = lib.mkForce "";
  networking.firewall.enable = true;

  nix.settings.experimental-features = [ "nix-command" "flakes" ];
  # Evaluating the NAS needs more memory than a small machine has.
  zramSwap.enable = true;

  environment.systemPackages = [ nasInstaller ];
  programs.bash.loginShellInit = ''
    case "$(tty)" in
      /dev/tty1 | /dev/ttyS0) nas-installer || true ;;
    esac
  '';

  system.build.installerPackages = pkgs.closureInfo { rootPaths = config.isoImage.storeContents; };
}
