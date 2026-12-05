{
  description = "NixOS NAS 0.1.1 appliance with ZFS, Authentik, CopyParty, on-demand services, and integrated operations";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.05";

    copyparty = {
      url = "github:9001/copyparty";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    {
      self,
      nixpkgs,
      copyparty,
      ...
    }:
    let
      system = "x86_64-linux";
      mkPkgs = systemName: import nixpkgs {
        system = systemName;
        overlays = [ copyparty.overlays.default ];
      };
      commonModules = [
        self.nixosModules.default
        ./local.nix
      ];
      mkConsumer = extraModules: nixpkgs.lib.nixosSystem {
        inherit system;
        modules = [
          self.nixosModules.default
          ./tests/nixos/hardware-configuration.nix
          ./tests/nixos/module-consumer.nix
        ] ++ extraModules;
      };
      qemuSystem = nixpkgs.lib.nixosSystem {
        system = "x86_64-linux";
        modules = commonModules ++ [ ./tests/nixos/qemu-installed.nix ];
      };
    in
    {
      nixosModules = rec {
        core = import ./modules/nas;
        default = { ... }: {
          imports = [
            copyparty.nixosModules.default
            core
          ];
          nixpkgs.overlays = [ copyparty.overlays.default ];
        };
        profiles = {
          core-storage = import ./modules/profiles/core-storage.nix;
          identity-sharing = import ./modules/profiles/identity-sharing.nix;
          observability = import ./modules/profiles/observability.nix;
          virtualization = import ./modules/profiles/virtualization.nix;
          all = import ./modules/profiles/all.nix;
        };
      };

      nixosConfigurations.nas = nixpkgs.lib.nixosSystem {
        inherit system;
        modules = commonModules ++ [ ./hardware-configuration.nix ];
      };

      nixosConfigurations.nas-ci-ready = nixpkgs.lib.nixosSystem {
        inherit system;
        modules = commonModules ++ [
          ./tests/nixos/hardware-configuration.nix
          ./tests/nixos/ready.nix
        ];
      };

      nixosConfigurations.nas-qemu = qemuSystem;

      nixosConfigurations.nas-qemu-package-upgrade = qemuSystem.extendModules {
        modules = [ ./tests/nixos/qemu-package-upgrade.nix ];
      };

      nixosConfigurations.nas-module-consumer = mkConsumer [ ];
      nixosConfigurations.nas-profile-core-storage = mkConsumer [ self.nixosModules.profiles."core-storage" ];
      nixosConfigurations.nas-profile-identity-sharing = mkConsumer [ self.nixosModules.profiles."identity-sharing" ];
      nixosConfigurations.nas-profile-observability = mkConsumer [ self.nixosModules.profiles.observability ];
      nixosConfigurations.nas-profile-virtualization = mkConsumer [ self.nixosModules.profiles.virtualization ];
      nixosConfigurations.nas-profile-all = mkConsumer [ self.nixosModules.profiles.all ];

      checks.x86_64-linux =
        let pkgs = mkPkgs "x86_64-linux";
        in {
          nas-vm = import ./tests/nixos/integration.nix {
            inherit pkgs self copyparty;
          };
          nas-vm-encrypted = import ./tests/nixos/encrypted.nix {
            inherit pkgs self copyparty;
          };
        };

      packages.x86_64-linux =
        let
          pkgs = mkPkgs "x86_64-linux";
          # Reuse the exact patched package installed by the appliance, not the
          # upstream Authentik package with a different closure.
          authentikBundle = import ./modules/nas/internal/authentik-package.nix {
            inherit (qemuSystem) pkgs;
            lib = qemuSystem.pkgs.lib;
          };
          vaultwardenBundle = pkgs.vaultwarden.override { dbBackend = "sqlite"; };
          cockpitZfsBuildPackages = pkgs.buildPackages // {
            yarn-berry = pkgs.buildPackages.yarn-berry.override {
              nodejs = pkgs.buildPackages.nodejs_22;
            };
          };
          cockpitZfsBundle = pkgs.cockpit-zfs.override {
            nodejs = pkgs.nodejs_22;
            yarn-berry = pkgs.yarn-berry.override { nodejs = pkgs.nodejs_22; };
            buildPackages = cockpitZfsBuildPackages;
          };
          # The integration VM enables TFTP, which adds partftpy to the
          # CopyParty runtime. Keep the exported core root aligned with the
          # package used by the VM service rather than exporting an incomplete
          # unconfigured CopyParty closure.
          copypartyBundle = pkgs.copyparty.overridePythonAttrs (old: {
            dependencies = old.dependencies ++ [ pkgs.python3Packages.partftpy ];
          });
          bundlePaths = with pkgs; {
            core = [
              bash
              cacert
              caddy
              chromium
              coreutils
              curl
              diffutils
              findutils
              gawk
              git
              gnugrep
              gnused
              iproute2
              jq
              keepassxc
              linuxPackages.kernel
              nodejs
              openssh
              procps
              (python3.withPackages (pythonPackages: [ pythonPackages.hypothesis pythonPackages.selenium ]))
              sanoid
              smartmontools
              pciutils
              vim
              skopeo
              systemd
              util-linux
              zfs
              copypartyBundle
              chromedriver
            ];
            identity = [ authentikBundle postgresql vaultwardenBundle syncthing ];
            observability = [ grafana ntfy-sh ];
            storage = [ restic cockpit-files cockpit-podman cockpitZfsBundle ];
          };
        in {
          core = pkgs.buildEnv {
            name = "nas-vm-bundle-core";
            paths = bundlePaths.core;
          };
          identity =
            assert qemuSystem.config.systemd.services.authentik.serviceConfig.ExecStart == "${authentikBundle}/bin/ak server";
            pkgs.buildEnv {
              name = "nas-vm-bundle-identity";
              paths = bundlePaths.identity;
            };
          observability = pkgs.buildEnv {
            name = "nas-vm-bundle-observability";
            paths = bundlePaths.observability;
          };
          storage = pkgs.buildEnv {
            name = "nas-vm-bundle-storage";
            paths = bundlePaths.storage;
          };
          vm-drivers = pkgs.buildEnv {
            name = "nas-vm-bundle-vm-drivers";
            paths = [ ];
          };
        };

      devShells.x86_64-linux.test =
        let pkgs = mkPkgs "x86_64-linux";
        in pkgs.mkShell {
          packages = [
            (pkgs.python3.withPackages (pythonPackages: with pythonPackages; [
              bandit
              coverage
              defusedxml
              diceware
              django
              django-csp
              hypothesis
              jsonschema
              ruamel-yaml
            ]))
            pkgs.actionlint
            pkgs.bats
            pkgs.caddy
            pkgs.exhaustive
            pkgs.go
            pkgs.go-tools
            pkgs.gosec
            pkgs.nodejs
            pkgs.pkg-config
            pkgs.prettier
            pkgs.pyright
            pkgs.ruff
            pkgs.semgrep
            pkgs.shellcheck
            pkgs.systemd
          ];
          buildInputs = [ pkgs.glib pkgs.json-glib ];
          LD_LIBRARY_PATH = pkgs.lib.makeLibraryPath [ pkgs.systemd ];
          NAS_V2_QUADLET_GENERATOR_BIN = "${pkgs.podman}/lib/systemd/system-generators/podman-system-generator";
          shellHook = ''
            echo "NixOS NAS security, property, and fuzz test tools are available." >&2
          '';
        };

      devShells.x86_64-linux.qemu-test =
        let pkgs = mkPkgs "x86_64-linux";
        in pkgs.mkShell {
          packages = with pkgs; [
            bats
            coreutils
            curl
            expect
            git
            gnutar
            jq
            libarchive
            openssh
            python3
            qemu
          ];
          shellHook = ''
            echo "NixOS NAS QEMU tools are available." >&2
            echo "Run: ./scripts/qemu-test.sh all" >&2
          '';
        };
    };
}
