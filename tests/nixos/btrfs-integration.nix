{ pkgs, self, copyparty }:

let
  timeoutBudget = builtins.fromJSON (builtins.readFile ../vm/timeout-budget.json);
  outerKillAfter = timeoutBudget.timeouts.killAfter;
  phaseBudget = phase:
    phase.fixedSeconds
    + phase.ordinaryWaits * timeoutBudget.ordinaryWaitSeconds
    + pkgs.lib.foldl' (total: key: total + (builtins.getAttr key timeoutBudget.timeouts)) 0 phase.timeoutKeys;
  guestWatchdog = pkgs.lib.foldl' (total: phase: total + phaseBudget phase) 0 timeoutBudget.encryptedPhases
    + timeoutBudget.encryptedSlackSeconds;
in

pkgs.testers.runNixOSTest {
  name = "nixos-nas-btrfs";
  globalTimeout = guestWatchdog + 2 * outerKillAfter
    + 2 * timeoutBudget.outer.nativeBoot + timeoutBudget.outer.nativeShutdown + timeoutBudget.outer.slack;

  node.specialArgs.nasProfiles = self.nixosModules.profiles;

  nodes.machine = { lib, ... }: {
    imports = [
      copyparty.nixosModules.default
      self.nixosModules.core
      ../../machine/local.nix
      ./vm-common.nix
    ];

    nas.firstStart.configFile = lib.mkForce "/var/lib/nas-test/setup/btrfs-first-start.json";
    nas.trustedInterfaces = lib.mkForce [ "eth1" ];
    nas.testing.readOnlyPackageSet = true;

    boot.loader.systemd-boot.enable = lib.mkForce true;
    boot.loader.efi.canTouchEfiVariables = lib.mkForce false;

    virtualisation = {
      memorySize = 8192;
      cores = 4;
      diskSize = 24576;
      # Mixed-size data disks (4 GiB + 6 GiB) plus a 6 GiB spare for replacement.
      # Explicit virtio serials let udev create /dev/disk/by-id/virtio-* links so
      # the disks manager accepts the spare for replacement.
      emptyDiskImages = [
        { size = 4096; driveConfig.deviceExtraOpts.serial = "nas-btrfs-a"; }
        { size = 6144; driveConfig.deviceExtraOpts.serial = "nas-btrfs-b"; }
        { size = 6144; driveConfig.deviceExtraOpts.serial = "nas-btrfs-spare"; }
      ];
      qemu.options = [
        "-device" "virtio-rng-pci"
      ];
    };
  };

  testScript = ''
    machine.start(allow_reboot=True)
    machine.wait_for_unit("multi-user.target")
    machine.succeed("test $(systemctl show -p Result --value nas-vm-test-repository.service) = success")
    machine.succeed(
      "timeout --verbose --signal=TERM --kill-after=${toString outerKillAfter}s ${toString guestWatchdog}s "
      "nas-vm-btrfs-guest-test --phase setup"
    )
    boot_id = machine.succeed("cat /proc/sys/kernel/random/boot_id").strip()
    machine.reboot()
    machine.wait_for_unit("multi-user.target")
    machine.wait_until_succeeds(f'test "$(cat /proc/sys/kernel/random/boot_id)" != "{boot_id}"')
    machine.succeed(
      "timeout --verbose --signal=TERM --kill-after=${toString outerKillAfter}s ${toString guestWatchdog}s "
      "nas-vm-btrfs-guest-test --phase post-reboot"
    )
    machine.succeed(
      "timeout --verbose --signal=TERM --kill-after=${toString outerKillAfter}s ${toString guestWatchdog}s "
      "nas-vm-btrfs-guest-test --phase degraded-replace"
    )
  '';
}
