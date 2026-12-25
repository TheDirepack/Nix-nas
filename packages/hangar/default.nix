# Hangar, a Cockpit page and a runner for Restic. This is a modified version:
# each change is a patch in ./patches. See docs/development/adr-0007-hangar.md.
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

stdenvNoCC.mkDerivation (final: {
  pname = "hangar";
  version = "1.0.10";

  src = fetchFromGitHub {
    owner = "ismetozalp";
    repo = "hangar";
    tag = "v${final.version}";
    hash = "sha256-/KUx5babcM+PxmU+T9d3whymoBh4xHCpjnJAiuDXvKU=";
  };

  # All of them, in the order of their numbers.
  patches = map (name: ./patches + "/${name}")
    (lib.filter (lib.hasSuffix ".patch") (lib.attrNames (builtins.readDir ./patches)));

  # The runner has the shebang of the store.
  buildInputs = [ python3 ];
  nativeCheckInputs = [ git nodejs python3 util-linux ];
  dontBuild = true;

  # The tests of upstream and of the patches. Those that need a network, Podman,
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
    node --test tests/unit/*.test.js
    node --test tests/integration/hangar-run*.test.js
    runHook postCheck
  '';

  installPhase = ''
    runHook preInstall
    install -d $out/share/cockpit/hangar $out/share/doc/hangar
    cp -r manifest.json index.html VERSION css js html $out/share/cockpit/hangar/
    # The host installs and updates the tools, so nothing loads these files.
    rm $out/share/cockpit/hangar/html/modals/{provision,update}.html \
      $out/share/cockpit/hangar/js/features/provision-ui.js
    install -Dm 0555 libexec/hangar-run $out/libexec/hangar-run
    install -m 0444 LICENSE README.md $out/share/doc/hangar/
    cat > $out/share/doc/hangar/MODIFICATIONS <<EOF
    This is Hangar ${final.version} with changes of the Nix-nas project:
    $(sed -n 's/^Subject: \[PATCH\] /- /p' $patches)
    EOF
    runHook postInstall
  '';

  # What the page itself runs. Cockpit adds these to its path.
  passthru.cockpitPath = [ restic rclone fuse3 ];

  meta = {
    description = "Cockpit page for Restic backups, modified for Nix-nas";
    homepage = "https://github.com/ismetozalp/hangar";
    license = lib.licenses.asl20;
    platforms = lib.platforms.linux;
  };
})
