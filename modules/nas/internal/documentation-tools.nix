args:
let
  inherit (args)
    nasIdentitySync
    nasPreset
    nasManagedServicesControl
    nasV2
    nasSecrets
    nasSetup
    nasState
    nasRebuild
    nasUpdate
    pkgs
  ;

  nasDocumentation = pkgs.runCommand "nas-searchable-documentation" {
    nativeBuildInputs = [ pkgs.coreutils pkgs.gnused pkgs.mdbook ];
  } ''
    work="$TMPDIR/nas-docs"
    cp -R ${../../../docs} "$work"
    chmod -R u+w "$work"

    cp ${../../../README.md} "$work/src/reference/project-README.md"
    cp ${../../../SECURITY.md} "$work/src/reference/project-SECURITY.md"
    cp ${../../../docs/operator/recovery.md} "$work/src/reference/project-RECOVERY.md"
    sed -i 's|(\.\./src/|(../|g; s|(operations\.md)|(commands.md)|g' "$work/src/reference/project-RECOVERY.md"
    cp ${../../../CHANGELOG.md} "$work/src/reference/project-CHANGELOG.md"

    emit_help() {
      title="$1"
      shift
      {
        printf '\n## %s\n\n```text\n' "$title"
        NO_COLOR=1 TERM=dumb timeout 15s "$@" --help 2>&1 || true
        printf '\n```\n'
      } >> "$work/src/reference/commands.md"
    }
    emit_help nas-identity-sync ${nasIdentitySync}/bin/nas-identity-sync
    emit_help nas-setup ${nasSetup}/bin/nas-setup
    emit_help nas-preset ${nasPreset}/bin/nas-preset
    emit_help nas-managed-services-control ${nasManagedServicesControl}/bin/nas-managed-services-control
    emit_help nas-v2 ${nasV2}/bin/nas-v2
    emit_help nas-state ${nasState}/bin/nas-state
    emit_help nas-secrets ${nasSecrets}/bin/nas-secrets
    emit_help nas-rebuild ${nasRebuild}/bin/nas-rebuild
    emit_help nas-update ${nasUpdate}/bin/nas-update

    emit_version() {
      title="$1"
      shift
      printf '| `%s` | `%s` |\n' "$title" "$(NO_COLOR=1 TERM=dumb timeout 10s "$@" 2>&1 | head -n 1 | tr '|' '/' || true)" \
        >> "$work/src/reference/installed-versions.md"
    }
    {
      printf '# Installed component versions\n\n'
      printf 'Generated from the exact package closures used to build this NAS generation.\n\n'
      printf '| Component | Reported version |\n|---|---|\n'
    } > "$work/src/reference/installed-versions.md"
    emit_version CopyParty ${pkgs.copyparty}/bin/copyparty --version
    emit_version Syncthing ${pkgs.syncthing}/bin/syncthing --version
    emit_version KeePassXC ${pkgs.keepassxc}/bin/keepassxc-cli --version
    emit_version Caddy ${pkgs.caddy}/bin/caddy version
    emit_version VictoriaMetrics ${pkgs.victoriametrics}/bin/victoria-metrics --version
    emit_version vmalert ${pkgs.victoriametrics}/bin/vmalert --version
    emit_version Grafana ${pkgs.grafana}/bin/grafana --version
    emit_version Telegraf ${pkgs.telegraf}/bin/telegraf --version
    emit_version ntfy ${pkgs.ntfy-sh}/bin/ntfy --version
    emit_version Restic ${pkgs.restic}/bin/restic version
    emit_version ZFS ${pkgs.zfs}/bin/zfs version
    emit_version Sanoid ${pkgs.sanoid}/bin/sanoid --version
    emit_version Syncoid ${pkgs.sanoid}/bin/syncoid --version
    emit_version btrbk ${pkgs.btrbk}/bin/btrbk --version
    emit_version Podman ${pkgs.podman}/bin/podman --version
    emit_version Nix ${pkgs.nix}/bin/nix --version

    emit_source() {
      title="$1"
      source="$2"
      destination="$3"
      language="$4"
      {
        printf '# %s\n\nGenerated from the release source tree.\n\n```%s\n' "$title" "$language"
        cat "$source"
        printf '\n```\n'
      } > "$work/src/reference/$destination"
    }
    emit_source "Disko OS-disk example" ${../../../installation/disko-os-disk-example.nix} disko-os-disk-example.md nix
    emit_source "Disko fresh-pool example" ${../../../installation/disko-fresh-pool-example.nix} disko-fresh-pool-example.md nix
    emit_source "Pool-layout worksheet" ${../../../installation/pool-layout.md} pool-layout.md markdown
    emit_source "Authentik NAS Syncthing user-settings blueprint" ${../../../authentik/blueprints/syncthing/nas-syncthing-user-settings.yaml} authentik-nas-user-settings-blueprint.md yaml

    mkdir -p "$out/share/cockpit/nas/docs"
    mdbook build "$work" --dest-dir "$out/share/cockpit/nas/docs"
  '';

  mkFrontendBundle = name: source:
    let
      frontendSource = pkgs.lib.cleanSourceWith {
        src = source;
        filter = path: type: !(builtins.elem (baseNameOf path) [ "node_modules" "dist" ]);
      };
    in pkgs.buildNpmPackage {
      nodejs = pkgs.nodejs_26;
      pname = name;
      version = pkgs.lib.removeSuffix "\n" (builtins.readFile ../../../VERSION);
      src = frontendSource;
      npmDeps = pkgs.importNpmLock { npmRoot = frontendSource; };
      npmConfigHook = pkgs.importNpmLock.npmConfigHook;
      NODE_ENV = "production";
      PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD = "1";
      npmFlags = [ "--include=dev" ];
      installPhase = ''
        runHook preInstall
        mkdir -p "$out"
        cp -R dist/. "$out/"
        npm ls --omit=dev --all --parseable | tail -n +2 | while IFS= read -r package; do
          find "$package" -maxdepth 1 -type f \( -iname 'LICENSE*' -o -iname 'COPYRIGHT*' -o -iname 'NOTICE*' \) \
            -exec install -Dm 0444 -t "$out/licenses/''${package##*/node_modules/}" {} +
        done
        test -s "$out/licenses/react/LICENSE"
        runHook postInstall
      '';
    };

  cockpitBundle = mkFrontendBundle "cockpit-nas-bundle" ../../../cockpit;
  wizardBundle = mkFrontendBundle "first-start-wizard-bundle" ../../../setup/first-start-wizard;

  cockpitNasPlugin =
    let
      plugin = pkgs.runCommand "cockpit-nas-management" { } ''
        install -d "$out/share/cockpit/nas"
        cp -R ${cockpitBundle}/. "$out/share/cockpit/nas/"
        cp -R ${nasDocumentation}/share/cockpit/nas/docs "$out/share/cockpit/nas/docs"
      '';
    in
    plugin // {
      passthru.cockpitPath = [ plugin ];
    };

  firstStartWizardStatic = pkgs.runCommand "first-start-wizard-static" { } ''
    install -d "$out/share/nas-portal-wizard"
    cp -R ${wizardBundle}/. "$out/share/nas-portal-wizard/"
  '';

  # What the licences of the libraries in our programs and pages ask us to pass on.
  nasLicenses = pkgs.runCommand "nas-licenses" { } ''
    install -Dm 0444 -t "$out" ${../../../LICENSE} ${../../../licenses}/*
    mv "$out"/*-LICENSE "$out/LICENSE"
    ln -s ${cockpitBundle}/licenses "$out/cockpit"
    ln -s ${wizardBundle}/licenses "$out/setup-page"
    cd ${nasV2.goModules}
    find . -type f \( -iname 'LICENSE*' -o -iname 'NOTICE*' -o -iname 'PATENTS*' \) -exec install -Dm 0444 {} "$out/go/{}" \;
    test -s "$out/go/go.yaml.in/yaml/v4/NOTICE"
  '';
in
{
  inherit nasLicenses nasDocumentation cockpitBundle cockpitNasPlugin firstStartWizardStatic;
}
