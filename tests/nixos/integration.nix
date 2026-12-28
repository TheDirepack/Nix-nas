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
  deviceAllowProbe = pkgs.writeText "nas-vm-device-allow.py" ''
    import errno
    import json
    import os
    import pathlib
    import stat
    import subprocess
    import sys
    import tempfile

    def attachment_lines(effective, service):
        result = subprocess.run(
            ["nas-v2", "systemd-attachments"],
            input=json.dumps({**effective, "service": service}),
            capture_output=True,
            text=True,
            check=True,
            timeout=30,
        )
        return json.loads(result.stdout)

    # DeviceAllow= filters on major:minor, not on the node path. Reusing
    # /dev/null's identity (1:3) would make the stdio grant below authorize
    # every variant, so use /dev/zero (1:5) for the probe aliases instead.
    probe_device = os.makedev(1, 5)

    # DeviceAllow cannot express a path containing whitespace, so projection
    # must refuse it instead of emitting a directive systemd will not honour.
    try:
        attachment_lines({}, {
            "runtime": {"type": "systemd"},
            "resources": {"accelerators": [{"mode": "shared", "device": "/dev/nas-deviceallow probe"}]},
        })
    except subprocess.CalledProcessError as error:
        assert "whitespace" in error.stderr
    else:
        raise AssertionError("a device path containing whitespace must be rejected")

    subprocess.run(["systemctl", "--version"], check=True)
    results = []
    with tempfile.TemporaryDirectory(prefix="nas-deviceallow-", dir="/run") as temporary:
        root = pathlib.Path(temporary)
        for index, device in enumerate(("/dev/nas-deviceallow-probe",)):
            node = pathlib.Path(device)
            os.mknod(node, stat.S_IFCHR | 0o600, probe_device)
            try:
                projected = attachment_lines({}, {
                    "runtime": {"type": "systemd"},
                    "resources": {"accelerators": [{"mode": "shared", "device": device}]},
                })
                for variant, lines, expected in (("denied", [], False), ("projected", projected, True)):
                    name = f"nas-vm-deviceallow-{index}-{variant}.service"
                    unit = pathlib.Path("/run/systemd/system") / name
                    report = root / f"{index}-{variant}.json"
                    probe = root / f"{index}-{variant}.py"
                    probe.write_text(
                        "import errno,json,os,pathlib\nresult={}\n"
                        "for name,mode in [('read',os.O_RDONLY),('write',os.O_WRONLY)]:\n"
                        " try:\n"
                        f"  fd=os.open({device!r},mode);os.close(fd);result[name]=True\n"
                        " except OSError as error:\n"
                        "  if error.errno not in (errno.EPERM,errno.EACCES):raise\n"
                        "  result[name]=False\n"
                        f"pathlib.Path({str(report)!r}).write_text(json.dumps(result))\n"
                    )
                    # /dev/null is always available for stdio even under DevicePolicy=strict;
                    # it is not the device under test and does not weaken enforcement.
                    stdio_allow = ["DeviceAllow=/dev/null rw"]
                    unit.write_text("\n".join([
                        "[Service]", "Type=oneshot", *stdio_allow, *lines,
                        # Strict mode removes systemd's implicit pseudo-device grants,
                        # so only an explicit rule can authorize the probe device.
                        "DevicePolicy=strict", f"ExecStart=${pkgs.python3}/bin/python {probe}", "",
                    ]))
                    try:
                        subprocess.run(["systemctl", "daemon-reload"], check=True)
                        subprocess.run(["systemctl", "start", name], check=True)
                        observed = json.loads(report.read_text())
                        results.append({"device": device, "variant": variant, "observed": observed})
                        print(json.dumps(results[-1]), flush=True)
                        assert observed == {"read": expected, "write": expected}, results[-1]
                    finally:
                        try:
                            subprocess.run(["systemctl", "stop", name], check=False)
                        finally:
                            unit.unlink(missing_ok=True)
                            subprocess.run(["systemctl", "daemon-reload"], check=False)
            finally:
                node.unlink()
    assert len(results) == 2
  '';
in

pkgs.testers.runNixOSTest {
  name = "nixos-nas";
  globalTimeout = guestWatchdog + 2 * outerKillAfter + timeoutBudget.timeouts.secretAdversarial
    + timeoutBudget.outer.nativeBoot + timeoutBudget.outer.nativeShutdown + timeoutBudget.outer.slack;

  node.specialArgs.nasProfiles = self.nixosModules.profiles;

  nodes.machine = { lib, ... }: {
    imports = [
      copyparty.nixosModules.default
      self.nixosModules.core
      ../../machine/local.nix
      ./vm-common.nix
    ];

    # The setup API must review and execute this plan.
    nas.firstStart.configFile = lib.mkForce "/var/lib/nas-test/setup/encrypted-first-start.json";
    # The guest chooses another pool than the one that setup proposes.
    nas.existingDatasets.vm-media.dataset = lib.mkForce "vault/media";
    nas.trustedInterfaces = lib.mkForce [ "eth1" ];
    nas.testing.readOnlyPackageSet = true;
    users.users.admin.openssh.authorizedKeys.keys = [
      "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICITestFixtureOnlyKeyMaterial000000000000000 nas-ci"
    ];

    boot.loader.systemd-boot.enable = lib.mkForce true;
    boot.loader.efi.canTouchEfiVariables = lib.mkForce false;

    nas.power.spinDown = { enable = true; afterMinutes = 1; };
    nas.power.night = { enable = true; on = "07:00"; };

    virtualisation = {
      memorySize = 8192;
      cores = 4;
      diskSize = 24576;
      emptyDiskImages = [ 8192 ];
      # The last one is a SATA disk that nobody uses.
      qemu.options = [
        "-device" "virtio-rng-pci"
        "-drive" "driver=null-co,read-zeroes=on,size=1G,if=none,id=idle"
        "-device" "ahci,id=sata"
        "-device" "ide-hd,drive=idle,bus=sata.0,serial=idle"
      ];
    };
  };

  testScript = ''
    machine.wait_for_unit("multi-user.target")
    machine.succeed("busctl --system call org.freedesktop.UDisks2 /org/freedesktop/UDisks2 org.freedesktop.DBus.ObjectManager GetManagedObjects >/dev/null")
    machine.succeed("test $(systemctl show -p Result --value nas-vm-test-repository.service) = success")
    disk_sleeps = "jq -e '.sda.asleep' /run/nas-power/disks.json"
    machine.wait_until_succeeds(disk_sleeps, timeout=300)
    machine.succeed("dd if=/dev/sda of=/dev/null bs=1M count=1 iflag=direct")
    machine.wait_until_succeeds("jq -e '.sda | (.asleep | not) and .wakes == 1' /run/nas-power/disks.json", timeout=120)
    oci_mount = r"tank-vm\x2doci\x2dpersist.mount"
    machine.succeed(f"systemctl start '{oci_mount}'")
    machine.succeed(f"test $(systemctl show -p ConditionResult --value '{oci_mount}') = no")
    machine.succeed(f"test $(systemctl show -p ActiveState --value '{oci_mount}') = inactive")
    machine.succeed("test ! -e /tank/vm-oci-persist")
    machine.succeed("${pkgs.python3}/bin/python ${deviceAllowProbe}")
    machine.succeed("test ! -e /run/nas-secret-runtime/live/ready")
    # The dirty service must gate reconciliation on the secret-ready marker:
    # before secrets are active it must not create reconcile.pending, and once
    # the ready marker exists it must queue reconciliation.
    machine.succeed("systemctl start nas-managed-services-dirty.service")
    machine.succeed("test $(systemctl show -p ActiveState --value nas-managed-services-dirty.service) = inactive")
    machine.succeed("test $(systemctl show -p Result --value nas-managed-services-dirty.service) = success")
    machine.succeed("test ! -e /run/nas-control/reconcile.pending")
    machine.succeed("install -d -m 0755 /run/nas-secret-runtime/live")
    machine.succeed("touch /run/nas-secret-runtime/live/ready")
    machine.succeed("systemctl start nas-managed-services-dirty.service")
    machine.succeed("test $(systemctl show -p ActiveState --value nas-managed-services-dirty.service) = inactive")
    machine.succeed("test $(systemctl show -p Result --value nas-managed-services-dirty.service) = success")
    machine.succeed("test -e /run/nas-control/reconcile.pending")
    # Serialization: readiness can disappear behind the lock, so the dirty
    # service must take /run/lock/nas-secrets.lock before it rechecks the ready
    # marker. While that lock is held the unit blocks and no marker appears.
    machine.succeed("rm -f /run/nas-control/reconcile.pending")
    machine.succeed("systemd-run --unit=nas-secrets-lock-holder ${pkgs.util-linux}/bin/flock -x /run/lock/nas-secrets.lock ${pkgs.bash}/bin/bash -c '${pkgs.coreutils}/bin/touch /run/nas-lock-holder-acquired && exec ${pkgs.coreutils}/bin/sleep 300'")
    machine.wait_until_succeeds("test -e /run/nas-lock-holder-acquired")
    machine.succeed("systemctl start --no-block nas-managed-services-dirty.service")
    machine.wait_until_succeeds("test $(systemctl show -p ActiveState --value nas-managed-services-dirty.service) = activating", timeout=15)
    machine.succeed("test ! -e /run/nas-control/reconcile.pending")
    machine.succeed("systemctl stop nas-managed-services-dirty.service")
    machine.succeed("test ! -e /run/nas-control/reconcile.pending")
    machine.succeed("systemctl stop nas-secrets-lock-holder.service")
    machine.succeed("systemctl reset-failed nas-secrets-lock-holder.service nas-managed-services-dirty.service || true")
    # Return to a clean pre-ready state for the existing reconcile checks.
    machine.succeed("rm -f /run/nas-secret-runtime/live/ready /run/nas-control/reconcile.pending")
    machine.succeed("systemctl start nas-managed-services-reconcile.service")
    machine.succeed("test $(systemctl show -p ConditionResult --value nas-managed-services-reconcile.service) = no")
    machine.succeed("test ! -e /run/nas-control/systemd-reconciled.json")
    machine.succeed("! systemctl is-active --quiet copyparty.service")
    machine.succeed("test ! -e /run/nas-control/rollback-guard/current-guard-unit")
    machine.succeed("systemctl start nas-v2-apply-failed.service")
    machine.succeed("test $(systemctl show -p ConditionResult --value nas-v2-apply-failed.service) = no")
    machine.succeed("! systemctl is-failed --quiet nas-v2-apply-failed.service")
    # NixOS renders a disabled unit as a /dev/null mask in /etc/systemd/system,
    # which outranks the V2 projection's /run/systemd/system units.
    machine.succeed("test -z \"$(systemctl list-unit-files --no-legend --state=masked,masked-runtime 'nas-*')\"")
    machine.succeed("printf '[Service]\\nType=oneshot\\nExecStart=${pkgs.coreutils}/bin/true\\n' >/run/systemd/system/nas-v2-firewall-rollback.service")
    machine.succeed("systemctl daemon-reload")
    machine.succeed("test $(systemctl show -p LoadState --value nas-v2-firewall-rollback.service) = loaded")
    machine.succeed("systemctl start nas-v2-firewall-rollback.service")
    machine.succeed("rm /run/systemd/system/nas-v2-firewall-rollback.service")
    machine.succeed("systemctl daemon-reload")
    machine.succeed("systemctl restart firewalld.service nas-firewall-baseline.service")
    machine.succeed("systemctl is-active --quiet nas-firewall-baseline.service")
    machine.succeed("firewall-cmd --state")
    machine.succeed("timeout --verbose --signal=TERM --kill-after=${toString outerKillAfter}s ${toString guestWatchdog}s nas-vm-encrypted-guest-test /dev/vdb")
    machine.succeed("timeout --signal=TERM --kill-after=${toString outerKillAfter}s ${toString timeoutBudget.timeouts.secretAdversarial}s nas-vm-secret-adversarial")
    # The delay lets the command answer before the machine is gone.
    machine.succeed("date --set 23:00 && systemd-run --on-active=5 systemctl start nas-power-off.service")
    machine.wait_for_shutdown()
  '';
}
