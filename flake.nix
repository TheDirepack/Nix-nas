{
  description = "NixOS NAS 0.1.27 appliance with ZFS, Authentik, CopyParty, on-demand services, and integrated operations";

  inputs = {
    # The settings of one machine. An installed NAS keeps its own in
    # nas.machineDir, outside this tree, and nas-update names them with
    # --override-input. So an update never meets a changed file here.
    machine = {
      url = "path:./machine";
      flake = false;
    };

    nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.11";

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
      machine,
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
        "${machine}/local.nix"
      ];
      specialArgs.nasProfiles = self.nixosModules.profiles;
      mkConsumer = extraModules: nixpkgs.lib.nixosSystem {
        inherit system;
        modules = [
          self.nixosModules.default
          ./tests/nixos/hardware-configuration.nix
          ./tests/nixos/module-consumer.nix
        ] ++ extraModules;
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
        inherit system specialArgs;
        modules = commonModules ++ [
          "${machine}/hardware-configuration.nix"
          # nas-rebuild builds this revision again.
          { system.configurationRevision = self.rev or null; }
        ];
      };

      nixosConfigurations.installer = nixpkgs.lib.nixosSystem {
        inherit system;
        modules = [
          (import ./modules/installer/image.nix {
            inherit self;
            inputs = [ nixpkgs copyparty ];
            inherit (self.nixosConfigurations.nas._module.args) nasInternal;
            version = nixpkgs.lib.fileContents ./VERSION;
          })
        ];
      };
      packages.x86_64-linux.installer-iso = self.nixosConfigurations.installer.config.system.build.isoImage;

      nixosConfigurations.nas-ci-ready = nixpkgs.lib.nixosSystem {
        inherit system specialArgs;
        modules = commonModules ++ [
          ./tests/nixos/hardware-configuration.nix
          ./tests/nixos/ready.nix
        ];
      };

      nixosConfigurations.nas-qemu = nixpkgs.lib.nixosSystem {
        inherit system specialArgs;
        modules = commonModules ++ [ ./tests/nixos/qemu-installed.nix ];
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
          nas-vm-btrfs = import ./tests/nixos/btrfs-integration.nix {
            inherit pkgs self copyparty;
          };
        };

      devShells.x86_64-linux.test =
        let pkgs = mkPkgs "x86_64-linux";
        in pkgs.mkShell {
          packages = [
            (pkgs.python3.withPackages (pythonPackages: with pythonPackages; [
              bandit
              django
              django-csp
              ruamel-yaml
            ]))
            pkgs.actionlint
            pkgs.mdbook
            pkgs.bats
            pkgs.caddy
            pkgs.exhaustive
            pkgs.go
            pkgs.go-tools
            pkgs.gosec
            pkgs.nodejs_26
            pkgs.prettier
            pkgs.pyright
            pkgs.ruff
            pkgs.semgrep
            pkgs.shellcheck
            pkgs.sqlite
            pkgs.systemd
          ];
          NAS_V2_QUADLET_GENERATOR_BIN = "${pkgs.podman}/lib/systemd/system-generators/podman-system-generator";
          shellHook = ''
            echo "NixOS NAS security and test tools are available." >&2
          '';
        };

      devShells.x86_64-linux.qemu-test =
        let pkgs = mkPkgs "x86_64-linux";
        in pkgs.mkShell {
          NAS_QEMU_OVMF_CODE = "${pkgs.OVMF.fd}/FV/OVMF_CODE.fd";
          NAS_QEMU_OVMF_VARS = "${pkgs.OVMF.fd}/FV/OVMF_VARS.fd";
          packages = with pkgs; [
            bats
            coreutils
            curl
            expect
            git
            gnutar
            jq
            libarchive
            nodejs_26
            openssh
            procps
            python3
            qemu
            util-linux
          ];
          shellHook = ''
            echo "NixOS NAS QEMU tools are available." >&2
            echo "Run: ./scripts/qemu-test.sh all" >&2
          '';
        };
    };
}
