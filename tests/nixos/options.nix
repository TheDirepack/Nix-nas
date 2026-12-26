# The appliance with every optional feature: its options, the options that name
# a port which nasInternal.appliancePorts does not list, and the problems of its
# units. scripts/check-options.py reads the result. A new feature belongs here.
let
  flake = builtins.getFlake (toString ../..);
  full = flake.nixosConfigurations.nas-profile-all.extendModules {
    modules = [
      ./valid/backup-hangar.nix
      ./valid/cloud-sync.nix
      ./valid/remote-access.nix
      ({ lib, ... }: {
        nas = {
          alerting.enable = lib.mkForce true;
          autoUpdate.enable = lib.mkOverride 10 true;
          observability = { enable = lib.mkForce true; ntfy.enable = lib.mkForce true; };
          power = {
            saving = lib.mkForce true;
            wakeOnLan = lib.mkForce true;
            spinDown.enable = lib.mkForce true;
            night.enable = lib.mkForce true;
          };
          power.ups = { enable = lib.mkForce true; mode = lib.mkForce "standalone"; driver = "usbhid-ups"; web.enable = lib.mkForce true; };
          zfsReplication = { enable = lib.mkForce true; target = lib.mkForce "backup@example:tank/nas"; };
        };
      })
    ];
  };
  inherit (full) lib;
  options = lib.collect lib.isOption full.options.nas;
  name = option: lib.showOption option.loc;
  owned = map (port: port.port) full._module.args.nasInternal.appliancePorts;
  # The seeded CopyParty claims the ports of TFTP itself.
  isPort = option: option.type.name == lib.types.port.name && !lib.hasPrefix "nas.tftp." (name option);
in
{
  options = map name options;
  unlistedPorts = map name (lib.filter (option: isPort option && !lib.elem option.value owned) options);
  unitProblems = import ./unit-graph.nix full;
}
