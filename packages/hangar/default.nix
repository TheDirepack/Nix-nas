# Hangar, a Cockpit page and a runner for Restic. This builds our fork.
# See docs/development/adr-0007-hangar.md.
{ lib
, stdenvNoCC
, fetchFromGitHub
, fuse3
, git
, nodejs
, python3
, rclone
, restic
, util-linux
}:

let
  # The release of upstream that the fork starts from.
  base = final: lib.head (lib.splitString "-" final.version);
  revision = "153a334a89a667414133b277ea4210035a6637f8";
in
stdenvNoCC.mkDerivation (final: {
  pname = "hangar";
  version = "1.1.0-nas.1";

  src = fetchFromGitHub {
    owner = "TheDirepack";
    repo = "hangar";
    rev = revision;
    hash = "sha256-75Lnx//wTgHKo+nllKzAzaiMYWdvKELQOpCi0k9bE74=";
  };

  # The runner has the shebang of the store.
  buildInputs = [ python3 ];
  nativeCheckInputs = [ git nodejs python3 util-linux ];
  postPatch = "install -m 0555 ${./repository-environment.py} libexec/repository-environment";
  dontBuild = true;

  # The tests of upstream and of the fork. Those that need a network, Podman,
  # libvirt or a repository are not among them.
  doCheck = true;
  checkPhase = ''
    runHook preCheck
    export HOME=$TMPDIR PYTHONDONTWRITEBYTECODE=1
    node tests/smoke.mjs
    patchShebangs libexec
    # The build has no /usr/bin/env, which the restic stub of this test names.
    substituteInPlace tests/integration/hangar-run-sizeguard.test.js \
      --replace-fail "#!/usr/bin/env python3" "#!$(command -v python3)"
    bash ${./contract.sh}
    node --test tests/unit/*.test.js
    node --test tests/integration/hangar-run*.test.js
    runHook postCheck
  '';

  installPhase = ''
    runHook preInstall
    install -d $out/share/cockpit/hangar $out/share/doc/hangar
    cp -r manifest.json index.html VERSION css js html $out/share/cockpit/hangar/
    # Set deployment flags on reads and saves, including existing settings files.
    substituteInPlace "$out/share/cockpit/hangar/js/core/config.js" \
      --replace-fail 'rescueImages: true,' 'rescueImages: false,' \
      --replace-fail 'hostManaged: false,' 'hostManaged: true,' \
      --replace-fail 'if (stored[k] !== undefined && stored[k] !== null)' \
        'if (k !== "hostManaged" && k !== "rescueImages" && stored[k] !== undefined && stored[k] !== null)'
    # The host installs and updates the tools, so nothing loads these files.
    rm $out/share/cockpit/hangar/html/modals/{provision,update}.html \
      $out/share/cockpit/hangar/js/features/provision-ui.js
    install -Dm 0555 -t $out/libexec libexec/hangar-run libexec/repository-environment
    install -m 0444 LICENSE README.md $out/share/doc/hangar/
    cat > $out/share/doc/hangar/MODIFICATIONS <<EOF
    This is a modified version of Hangar ${base final}, https://github.com/ismetozalp/hangar
    The changes: https://github.com/TheDirepack/hangar/compare/v${base final}...${revision}
    EOF
    runHook postInstall
  '';

  # What the page itself runs. Cockpit adds these to its path.
  passthru.cockpitPath = [ restic rclone fuse3 ];

  meta = {
    description = "Cockpit page for Restic backups, modified for Nix-nas";
    homepage = "https://github.com/TheDirepack/hangar";
    license = lib.licenses.asl20;
    platforms = lib.platforms.linux;
  };
})
