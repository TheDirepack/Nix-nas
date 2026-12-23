{ config, lib, pkgs, nasInternal, ... }:

let
  sourceTree = lib.cleanSourceWith {
    src = ../..;
    filter = path: _type:
      let name = builtins.baseNameOf path;
      in !(
        lib.elem name [ ".git" ".cache" ".pytest_cache" "__pycache__" "result" ]
        || lib.hasPrefix "result-" name
        || lib.hasSuffix ".pyc" name
      );
  };
  authentikProxy = pkgs.authentik-outposts.proxy;
  testOciImage = tag: body: pkgs.dockerTools.buildLayeredImage {
    name = "localhost/nas-v2-vm-probe";
    inherit tag;
    contents = [ pkgs.busybox pkgs.sqlite ];
    extraCommands = ''
      mkdir -p www usr/local/bin
      # lifecycle-probe.py runs a Python application on this image offline.
      printf '%s\n' '#!/bin/sh' 'exec /bin/sh "$@"' > usr/local/bin/python
      chmod 0755 usr/local/bin/python
      printf '%s\n' ${lib.escapeShellArg body} > www/index.html
    '';
    config.Cmd = [ "/bin/httpd" "-f" "-p" "8080" "-h" "/www" ];
  };
  testOciImageV1 = testOciImage "v1" "nas-v2-oci-v1";
  testOciImageV2 = testOciImage "v2" "nas-v2-oci-v2";

  guestTestSource = builtins.readFile ../vm/guest-test.sh;
  ociSnapshotConfig = pkgs.writeTextDir "sanoid.conf" ''
    [tank/nas/vm-oci-persist]
    use_template = production
    recursive = no

    [template_production]
    ${lib.generators.toKeyValue {
      mkKeyValue = key: value:
        "${key} = ${if lib.isBool value then (if value then "yes" else "no") else toString value}";
    } config.services.sanoid.templates.production}
  '';
  initializeOciSnapshots = pkgs.writeShellApplication {
    name = "nas-vm-initialize-oci-snapshots";
    runtimeInputs = [ pkgs.sanoid ];
    text = ''
      # The rollback test destroys snapshots that Sanoid's cache still lists,
      # so read the live inventory and take what the policy misses.
      sanoid --take-snapshots --force-update --configdir ${nasInternal.sanoidMonitorConfig} \
        --cache-dir /var/cache/nas-vm-oci-sanoid --run-dir /run/nas-vm-oci-sanoid
      # Parent-recursive snapshots predate this late-created test dataset.
      # Bootstrap its real policy snapshots without changing the parent policy.
      sanoid --take-snapshots --force-update --configdir ${ociSnapshotConfig} \
        --cache-dir /var/cache/nas-vm-oci-sanoid --run-dir /run/nas-vm-oci-sanoid
      sanoid --monitor-snapshots --force-update --configdir ${ociSnapshotConfig} \
        --cache-dir /var/cache/nas-vm-oci-sanoid --run-dir /run/nas-vm-oci-sanoid
    '';
  };

  guestTest = pkgs.writeShellApplication {
    name = "nas-vm-guest-test";
    runtimeInputs = with pkgs; [
      bash
      caddy
      chromium
      chromedriver
      coreutils
      curl
      diffutils
      findutils
      git
      gnugrep
      iproute2
      jq
      keepassxc
      nodejs_26
      openssh
      (python3.withPackages (pythonPackages: [
        pythonPackages.jsonschema
        pythonPackages.ruamel-yaml
        pythonPackages.selenium
      ]))
      procps
      systemd
      util-linux
      zfs
      authentikProxy
    ];
    text = ''
      ${builtins.readFile ../../scripts/lib/nas-vm-report.sh}
      ${builtins.readFile ../../scripts/lib/nas-vm-cleanup.sh}
      ${builtins.readFile ../../scripts/lib/nas-vm-process-cleanup.sh}
      export NAS_VM_TIMEOUT_BUDGET_FILE=/var/lib/nas-test/repo/tests/vm/timeout-budget.json
      ${builtins.readFile ../vm/timeout-budget.sh}
      ${builtins.readFile ../../scripts/lib/nas-vm-secret-input.sh}
      # Dedicated CI jobs have already qualified source tests, tooling, the
      # Cockpit production bundle, and Nix reference configurations before QEMU.
      # Keep nas-preflight exercised in the installed VM without recursively
      # rerunning those expensive owners during first-run and command smoke.
      export NAS_PREFLIGHT_SKIP_TESTS=1
      export NAS_PREFLIGHT_SKIP_TOOLING=1
      export NAS_PREFLIGHT_SKIP_NIX=1
      export NAS_PREFLIGHT_SKIP_COCKPIT_BUNDLE=1

      if [[ "''${1:-}" == "--oci-probe" ]]; then
        shift
        exec python3 /var/lib/nas-test/repo/tests/vm/oci-probe.py "$@"
      fi

      if [[ "''${1:-}" == "--setup-reboot-e2e" ]]; then
        shift
        exec python3 /var/lib/nas-test/repo/tests/vm/setup-reboot-e2e.py "$@"
      fi

      ${builtins.readFile ../../scripts/lib/nas-vm-profile.sh}
      nas_vm_profile_install

      ${guestTestSource}
    '';
  };
  secretAdversarialTest = pkgs.writeShellApplication {
    name = "nas-vm-secret-adversarial";
    runtimeInputs = with pkgs; [
      bash
      coreutils
      findutils
      gawk
      gnugrep
      keepassxc
      systemd
      util-linux
    ];
    text = builtins.readFile ../vm/secret-adversarial.sh;
  };
  reconfigureTest = pkgs.writeShellApplication {
    name = "nas-vm-reconfigure-test";
    runtimeInputs = [ initializeOciSnapshots ] ++ (with pkgs; [
      coreutils
      gnugrep
      jq
      python3
      systemd
      util-linux
      zfs
    ]);
    text = ''
      ${builtins.readFile ../vm/timeout-budget.sh}
      ${builtins.readFile ../vm/reconfigure-system.sh}
    '';
  };
  encryptedGuestTest = pkgs.writeShellApplication {
    name = "nas-vm-encrypted-guest-test";
    runtimeInputs = with pkgs; [
      bash
      coreutils
      gnugrep
      jq
      keepassxc
      procps
      systemd
      util-linux
      zfs
    ];
    text = ''
      ${builtins.readFile ../../scripts/lib/nas-vm-report.sh}
      ${builtins.readFile ../../scripts/lib/nas-vm-cleanup.sh}
      ${builtins.readFile ../../scripts/lib/nas-vm-process-cleanup.sh}
      ${builtins.readFile ../vm/timeout-budget.sh}
      ${builtins.readFile ../../scripts/lib/nas-vm-secret-input.sh}
      ${builtins.readFile ../../scripts/lib/nas-vm-profile.sh}
      nas_vm_profile_install
      ${builtins.readFile ../vm/encrypted-guest-test.sh}
    '';
  };
in
{
  imports = [ ./installation-ready-fixture.nix ];

  networking.hostName = lib.mkForce "nas-test";
  networking.hostId = lib.mkForce "c1a05eed";
  networking.useDHCP = lib.mkDefault true;
  # Browser checks use the same public hostname as the Authentik provider. Keep
  # that name resolvable inside the isolated guest without depending on a host
  # DNS service or a physical NIC.
  networking.extraHosts = "127.0.0.1 nas-test.local";
  boot.supportedFilesystems = [ "zfs" ];

  # Pool import uses -N after reboot; V2 storage declarations do not own mounts.
  systemd.mounts = [
    {
      what = "tank/nas/vm-oci-persist";
      where = "/tank/vm-oci-persist";
      type = "zfs";
      options = "zfsutil";
      requiredBy = [ "nas-protected-services.target" ];
      partOf = [ "nas-protected-services.target" ];
      requires = [ "nas-zfs-mount-guard.service" ];
      after = [ "nas-zfs-mount-guard.service" ];
      before = [
        "nas-managed-services-reconcile.service"
        "nas-v2-vm-oci-persist.service"
        "umount.target"
      ];
      conflicts = [ "umount.target" ];
      unitConfig = {
        # This mount starts after unlock, outside the boot local-fs transaction.
        DefaultDependencies = false;
        ConditionPathExists = "/var/lib/nas-test/oci-probe-baseline.json";
      };
    }
  ];

  # The NixOS test kernel does not expose the per-service cgroup pressure file
  # that systemd 260 otherwise tries to bind into copyparty's private mount
  # namespace. The production service keeps its normal host accounting policy.
  systemd.services.copyparty.serviceConfig.MemoryPressureWatch = lib.mkForce "off";
  # Health must not inspect the disposable dataset between creation and its
  # initial policy snapshots. The timer still runs the full appliance policy.
  # The wrapper keeps the production policy: the appliance has no /etc/sanoid,
  # because the Sanoid module and the production unit both use generated
  # configuration directories.
  systemd.services.nas-zfs-snapshot-health.serviceConfig.StateDirectory = "nas-test";
  systemd.services.nas-zfs-snapshot-health.serviceConfig.ExecStart = lib.mkForce (
    "${pkgs.util-linux}/bin/flock /var/lib/nas-test/.snapshot-health.lock "
    + "${pkgs.sanoid}/bin/sanoid --monitor-snapshots --force-update --configdir ${nasInternal.sanoidMonitorConfig}"
  );

  users.users.admin = {
    isNormalUser = true;
    linger = true;
    autoSubUidGidRange = true;
    extraGroups = [ "wheel" "nas-administrators" "nas-operations" ];
    hashedPasswordFile = lib.mkForce (toString (pkgs.writeText "vm-admin-password-hash" "$6$nixosnas$Hsg1F2Cw2J25Jj9ZMzgEC8uiPgOS.DP/A8Pi28n.oXWw.CuB529luz/tBoCaxVXkuP6NqDmqUUUf5scB1/7jU1"));
    openssh.authorizedKeys.keys = lib.mkAfter [ "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICITestFixtureOnlyKeyMaterial000000000000000 nas-ci" ];
  };
  security.sudo.wheelNeedsPassword = lib.mkForce false;

  services.openssh.settings = {
    PasswordAuthentication = lib.mkForce false;
    KbdInteractiveAuthentication = lib.mkForce false;
    PermitRootLogin = lib.mkForce "no";
  };

  nas = {
    installationReady = lib.mkForce true;
    configurationDir = lib.mkForce "/var/lib/nas-test/repo";
    # The guest fixture and the identity bootstrap must agree on the
    # browser-facing public host, including the HTTPS port, or the bootstrap
    # portal provider ends up with an external host the fixtures reject.
    identity.publicHost = lib.mkForce "nas-test.local:8443";
    zfsImportAtBoot = lib.mkForce false;
    zfsEncryption.acknowledgeUnencrypted = lib.mkForce true;
    autoUpdate.enable = lib.mkForce false;
    backup = {
      enable = lib.mkForce true;
      allowSamePoolRepository = lib.mkForce true;
      repositoryFile = lib.mkForce "";
      passwordFile = "/var/lib/nas-backup/restic-password";
    };
    virtualization.enable = lib.mkForce false;
    tftp.enable = lib.mkForce false;
    alerting.enable = lib.mkForce true;
    observability = {
      enable = lib.mkForce true;
      grafana.enable = lib.mkForce true;
      ntfy.enable = lib.mkForce true;
    };
    syncthing.enable = lib.mkForce true;
    vaultwarden.enable = lib.mkForce true;
    power.ups.enable = lib.mkForce false;
  };

  environment.systemPackages = [
    initializeOciSnapshots
    guestTest
    secretAdversarialTest
    encryptedGuestTest
    reconfigureTest
    pkgs.parted
    pkgs.e2fsprogs
    pkgs.expect
    pkgs.python3
  ];
  environment.etc = {
    "nas-test/oci-vm-probe-v1.tar".source = testOciImageV1;
    "nas-test/oci-vm-probe-v2.tar".source = testOciImageV2;
  };

  systemd.services.nas-vm-test-repository = {
    description = "Materialize the NAS source tree for in-VM validation";
    wantedBy = [ "multi-user.target" ];
    before = [ "nas-protected-services.target" ];
    serviceConfig.Type = "oneshot";
    script = ''
      set -euo pipefail
      if [[ ! -d /var/lib/nas-test/repo/.git ]]; then
        rm -rf /var/lib/nas-test/repo
        install -d -m 0755 /var/lib/nas-test/repo
        cp -R ${sourceTree}/. /var/lib/nas-test/repo/
        chmod -R u+w /var/lib/nas-test/repo
        cd /var/lib/nas-test/repo
        ${pkgs.git}/bin/git init -q
        ${pkgs.git}/bin/git config user.name "NixOS NAS VM"
        ${pkgs.git}/bin/git config user.email "vm-test@nas.local"
        ${pkgs.git}/bin/git add -A
        ${pkgs.git}/bin/git commit -q -m "VM test source"
      fi
    '';
  };

  systemd.services.nas-vm-setup-reboot-e2e = {
    description = "Resume the VM setup reboot lifecycle";
    wantedBy = [ "multi-user.target" ];
    wants = [ "network-online.target" "nas-vm-test-repository.service" "nas-bootstrap-runtime-select.service" ];
    after = [ "network-online.target" "nas-vm-test-repository.service" "nas-bootstrap-runtime-select.service" ];
    path = [ config.system.path ];
    unitConfig.ConditionPathExists = "/var/lib/nas-test/setup-reboot-e2e-state.json";
    serviceConfig = {
      Type = "oneshot";
      TimeoutStartSec = "20min";
      ExecStart = "${guestTest}/bin/nas-vm-guest-test --setup-reboot-e2e --resume";
    };
  };
}
