# The upstream ZFS plugin of Cockpit. The package of NixOS 26.05 needs Node 22
# (NixOS/nixpkgs#530137) and is still the baseline of the upgrade rehearsal.
# Delete this file when that baseline moves to a later release.
pkgs:
let
  withNode22 = packages: packages.yarn-berry.override { nodejs = packages.nodejs_22; };
in
if pkgs.cockpit-zfs.override.__functionArgs ? buildPackages then
  pkgs.cockpit-zfs.override {
    nodejs = pkgs.nodejs_22;
    yarn-berry = withNode22 pkgs;
    buildPackages = pkgs.buildPackages // { yarn-berry = withNode22 pkgs.buildPackages; };
  }
else
  pkgs.cockpit-zfs
