{ config, lib, pkgs, nasInstallationReadyTestFixture }:

let
  common = { inherit config lib pkgs; };

  mergeChecked = label: left: right:
    let
      duplicates = lib.intersectLists (lib.attrNames left) (lib.attrNames right);
    in
      if duplicates != [ ] then
        throw "NAS internal export collision while merging ${label}: ${lib.concatStringsSep ", " duplicates}"
      else
        left // right;

  base = import ./base.nix common;
  caddy_helpers = import ./caddy-helpers.nix (common // base);
  core = mergeChecked "base and Caddy helpers" base caddy_helpers;

  v2_tools = import ./v2-tools.nix (common // core);
  with_v2 = mergeChecked "core and V2 tools" core v2_tools;
  secret_tools = import ./secret-tools.nix (common // with_v2);
  with_secrets = mergeChecked "V2 and secret tools" with_v2 secret_tools;
  storage_tools = import ./storage-tools.nix (common // with_secrets);
  with_storage = mergeChecked "secret and storage tools" with_secrets storage_tools;
  power_tools = import ./power-tools.nix (common // with_storage);
  with_power = mergeChecked "storage and power tools" with_storage power_tools;
  maintenance_tools = import ./maintenance-tools.nix (common // with_power);
  with_maintenance = mergeChecked "power and maintenance tools" with_power maintenance_tools;
  account_tools = import ./account-tools.nix (common // with_maintenance // { inherit nasInstallationReadyTestFixture; });
  with_accounts = mergeChecked "maintenance and account tools" with_maintenance account_tools;
  documentation_tools = import ./documentation-tools.nix (common // with_accounts);
  with_documentation = mergeChecked "account and documentation tools" with_accounts documentation_tools;
  # What only this project builds and no option changes. The installer image
  # carries it, so that a new NAS needs no compiler.
  prebuiltPackages = with with_documentation; [
    cockpitBundle
    firstStartWizardStatic
    nasCockpitDispatch
    nasCockpitGate
    nasControl
    nasKeepass
    nasLicenses
    nasServiceCommands
    nasUpdateBinary
    nasV2
  ];
in
  mergeChecked "documentation tools and the prebuilt list" with_documentation { inherit prebuiltPackages; }
