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
  # The application that takes the sign-in of V2 applications: tests/vm/sign-in-app.py.
  testSignInImage = pkgs.dockerTools.buildLayeredImage {
    name = "localhost/nas-v2-vm-sign-in";
    tag = "v1";
    contents = [ pkgs.python3Minimal ];
    extraCommands = ''
      cp ${../vm/sign-in-app.py} app.py
    '';
    config.Cmd = [ "/bin/python3" "/app.py" ];
  };
  testOciImageV1 = testOciImage "v1" "nas-v2-oci-v1";
  testOciImageV2 = testOciImage "v2" "nas-v2-oci-v2";

  # For the control servers of tests/vm/remote-access.sh.
  vpnTls = pkgs.runCommand "nas-vm-vpn-tls" { nativeBuildInputs = [ pkgs.openssl ]; } ''
    mkdir $out
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 \
      -subj "/CN=NAS VM test" -addext "subjectAltName=IP:10.252.0.2" -keyout $out/key.pem -out $out/cert.pem
  '';

  guestTestSource = builtins.readFile ../vm/guest-test.sh;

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
      kmod
      nftables
      nodejs_26
      openssh
      (python3.withPackages (pythonPackages: [
        pythonPackages.ruamel-yaml
        pythonPackages.selenium
      ]))
      procps
      rclone
      restic
      systemd
      util-linux
      zfs
    ] ++ [ config.services.postgresql.package ];
    text = ''
      ${builtins.readFile ../../scripts/lib/nas-vm-report.sh}
      ${builtins.readFile ../../scripts/lib/nas-vm-cleanup.sh}
      ${builtins.readFile ../../scripts/lib/nas-vm-process-cleanup.sh}
      export NAS_VM_TIMEOUT_BUDGET_FILE=/var/lib/nas-test/repo/tests/vm/timeout-budget.json
      ${builtins.readFile ../vm/timeout-budget.sh}
      ${builtins.readFile ../../scripts/lib/nas-vm-secret-input.sh}

      if [[ "''${1:-}" == "--oci-probe" ]]; then
        shift
        exec python3 /var/lib/nas-test/repo/tests/vm/oci-probe.py "$@"
      fi

      if [[ "''${1:-}" == "--hangar" ]]; then
        shift
        exec bash /var/lib/nas-test/repo/tests/vm/hangar.sh "$@"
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
    runtimeInputs = with pkgs; [
      coreutils
      gnugrep
      jq
      python3
      systemd
      util-linux
      zfs
    ];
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
  btrfsGuestTest = pkgs.writeShellApplication {
    name = "nas-vm-btrfs-guest-test";
    runtimeInputs = with pkgs; [
      bash
      btrfs-progs
      coreutils
      cryptsetup
      curl
      expect
      findutils
      gnugrep
      gzip
      jq
      keepassxc
      kmod
      procps
      python3
      systemd
      util-linux
    ];
    text = ''
      ${builtins.readFile ../../scripts/lib/nas-vm-report.sh}
      ${builtins.readFile ../../scripts/lib/nas-vm-cleanup.sh}
      ${builtins.readFile ../../scripts/lib/nas-vm-process-cleanup.sh}
      export NAS_VM_TIMEOUT_BUDGET_FILE=/var/lib/nas-test/repo/tests/vm/timeout-budget.json
      ${builtins.readFile ../vm/timeout-budget.sh}
      ${builtins.readFile ../../scripts/lib/nas-vm-secret-input.sh}
      ${builtins.readFile ../../scripts/lib/nas-vm-profile.sh}
      nas_vm_profile_install
      ${builtins.readFile ../vm/btrfs-guest-test.sh}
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
  boot.supportedFilesystems = [ "zfs" "btrfs" ];

  # Pool import uses -N after reboot; V2 storage declarations do not own mounts.
  systemd.mounts = [
    {
      what = "tank/nas/vm-oci-persist";
      where = "/tank/vm-oci-persist";
      type = "zfs";
      options = "zfsutil";
      requiredBy = [ "nas-protected-services.target" ];
      partOf = [ "nas-protected-services.target" ];
      requires = [ "nas-storage-mount-guard.service" ];
      after = [ "nas-storage-mount-guard.service" ];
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

  systemd.services.nas-existing-datasets.unitConfig.ConditionPathExists = "/var/lib/nas-test/existing-datasets";

  # The NixOS test kernel does not expose the per-service cgroup pressure file
  # that systemd 260 otherwise tries to bind into copyparty's private mount
  # namespace. The production service keeps its normal host accounting policy.
  systemd.services.copyparty.serviceConfig.MemoryPressureWatch = lib.mkForce "off";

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
    autoUpdate.enable = lib.mkForce false;
    backup.enable = lib.mkForce true;
    # tests/vm/cloud-sync.sh starts these tasks.
    cloudSync.tasks = lib.mapAttrs (name: task: { onCalendar = "yearly"; folder = "vm-cloud/${name}"; } // task) {
      push = { direction = "push"; remote = "cloud:shared"; };
      pull = { direction = "pull"; remote = "cloud:shared"; };
      mirror = { direction = "mirror"; remote = "secret:mirror"; maxDelete = 1; maxDeletePercent = 50; };
    };
    # guest-test.sh makes the interface of this network.
    networking.overlays.vm-net.interface = "nasnet0";
    remoteAccess = {
      tailscale = { enable = true; controlServer = "https://10.252.0.2:8085"; };
      netbird = { enable = true; controlServer = "https://10.252.0.2:8443"; };
    };
    mcp.enable = true;
    # tests/vm/presets.sh installs from this commit.
    presets.catalogue = "https://raw.githubusercontent.com/TheDirepack/Nix-nas-presets/a08e0149f294059f81b11d2d11cda40631a230ab";
    networking.overlays.netbird.management = [ "ssh" "console" ];
    # The encrypted guest test makes this dataset as another system would.
    existingDatasets.vm-media = { dataset = "tank/media"; snapshots = false; };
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
    guestTest
    secretAdversarialTest
    encryptedGuestTest
    btrfsGuestTest
    reconfigureTest
    pkgs.parted
    pkgs.e2fsprogs
    pkgs.expect
    pkgs.headscale
    pkgs.netbird-combined
    pkgs.python3
  ];
  security.pki.certificateFiles = [ "${vpnTls}/cert.pem" ];
  environment.etc = {
    "nas-test/vpn-tls".source = vpnTls;
    "nas-test/oci-vm-probe-v1.tar".source = testOciImageV1;
    "nas-test/oci-vm-probe-v2.tar".source = testOciImageV2;
    "nas-test/oci-vm-sign-in.tar".source = testSignInImage;
    "nas-test/hangar".source = pkgs.runCommand "nas-vm-hangar-fixture" { nativeBuildInputs = [ pkgs.nodejs ]; } ''
      node ${../vm/hangar-fixture.cjs} ${nasInternal.hangar}/share/cockpit/hangar \
        ${config.systemd.tmpfiles.settings."10-nas-hangar"."/etc/hangar/jobs/nas.json".C.argument} $out
    '';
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
    wants = [ "network-online.target" "nas-vm-test-repository.service" "nas-control-plane-prepare.service" ];
    after = [ "network-online.target" "nas-vm-test-repository.service" "nas-control-plane-prepare.service" ];
    path = [ config.system.path ];
    unitConfig.ConditionPathExists = "/var/lib/nas-test/setup-reboot-e2e-state.json";
    serviceConfig = {
      Type = "oneshot";
      EnvironmentFile = "-/var/lib/nas-storage/choice.env";
      TimeoutStartSec = "20min";
      ExecStart = "${guestTest}/bin/nas-vm-guest-test --setup-reboot-e2e --resume";
    };
  };
}
