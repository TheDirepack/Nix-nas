# Hangar, a Cockpit page and a runner for Restic. This builds our fork.
# See docs/development/adr-0007-hangar.md.
{ lib
, stdenvNoCC
, coreutils
, fetchFromGitHub
, fuse3
, git
, iproute2
, makeWrapper
, nodejs
, openssl
, python3
, rclone
, restic
, restic-rest-server
, systemd
, util-linux
}:

let
  # The release of upstream that the fork starts from.
  base = final: lib.head (lib.splitString "-" final.version);
  revision = "adc616f3abccf1afa90201613dbd013e336aeca6";
in
stdenvNoCC.mkDerivation (final: {
  pname = "hangar";
  version = "1.1.0-nas.3";

  src = fetchFromGitHub {
    owner = "TheDirepack";
    repo = "hangar";
    rev = revision;
    hash = "sha256-Z6NfMbQgKwJOhkAOaUY6latcp/5/6lSCMK584uVxo/I=";
  };

  # The runner has the shebang of the store.
  buildInputs = [ python3 ];
  nativeBuildInputs = [ makeWrapper ];
  # With the last three the tests of Buddy Backup run a real pair of hosts.
  nativeCheckInputs = [ git nodejs python3 util-linux openssl restic restic-rest-server ];
  postPatch = ''
    install -m 0555 ${./repository-environment.py} libexec/repository-environment
    # Units name these, so the tests of Buddy Backup need them too.
    substituteInPlace libexec/hangar-buddy \
      --replace-fail /usr/lib/systemd/systemd-socket-proxyd ${systemd}/lib/systemd/systemd-socket-proxyd \
      --replace-fail 'ExecStartPre=/bin/sleep' 'ExecStartPre=${coreutils}/bin/sleep'
  '';
  dontBuild = true;

  # The tests of upstream and of the fork. Those that need a network, Podman,
  # libvirt or a repository are not among them.
  doCheck = true;
  checkPhase = ''
    runHook preCheck
    export HOME=$TMPDIR PYTHONDONTWRITEBYTECODE=1
    node tests/smoke.mjs
    patchShebangs libexec tests/integration/fake-systemctl.py
    # The build has no /usr/bin/env, which the restic stub of this test names.
    substituteInPlace tests/integration/hangar-run-sizeguard.test.js \
      --replace-fail "#!/usr/bin/env python3" "#!$(command -v python3)"
    bash ${./contract.sh}
    node --test tests/unit/*.test.js
    node --test tests/integration/hangar-run*.test.js
    timeout 900 node --test tests/integration/buddy-{life,pairing,port,storage}.test.js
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
      --replace-fail 'buddyBackup: false,' 'buddyBackup: true,' \
      --replace-fail 'if (stored[k] !== undefined && stored[k] !== null)' \
        'if (k !== "hostManaged" && k !== "rescueImages" && stored[k] !== undefined && stored[k] !== null)'
    # Buddy Backup is on until someone switches it off. Without a buddy it is a page
    # and nothing else: no listener, no unit.
    substituteInPlace "$out/share/cockpit/hangar/js/core/buddy.js" \
      --replace-fail /usr/libexec/hangar/hangar-buddy $out/libexec/hangar-buddy
    substituteInPlace libexec/hangar-run --replace-fail 'BUDDY_DEFAULT = False' 'BUDDY_DEFAULT = True'
    substituteInPlace libexec/hangar-buddy \
      --replace-fail 'SWITCH_DEFAULT = False' 'SWITCH_DEFAULT = True' \
      --replace-fail '"HANGAR_WANTS_DIR", ""' '"HANGAR_WANTS_DIR", "/etc/hangar/units/nas-protected-services.target.wants"' \
      --replace-fail '"HANGAR_UNIT_DIR", "/etc/systemd/system"' '"HANGAR_UNIT_DIR", "/etc/hangar/units"' \
      --replace-fail /usr/libexec/hangar/hangar-buddy $out/libexec/hangar-buddy
    # The host installs and updates the tools, so these files are not there, and the page
    # does not ask for them.
    substituteInPlace "$out/share/cockpit/hangar/js/boot.js" \
      --replace-fail "        'html/modals/provision.html',"$'\n' "" \
      --replace-fail "        'html/modals/update.html',"$'\n' ""
    substituteInPlace "$out/share/cockpit/hangar/index.html" \
      --replace-fail '<script src="js/features/provision-ui.js"></script>'$'\n' ""
    rm $out/share/cockpit/hangar/html/modals/{provision,update}.html \
      $out/share/cockpit/hangar/js/features/provision-ui.js
    install -Dm 0555 -t $out/libexec libexec/hangar-run libexec/repository-environment libexec/hangar-buddy
    wrapProgram $out/libexec/hangar-buddy \
      --prefix PATH : ${lib.makeBinPath [ coreutils iproute2 openssl restic-rest-server systemd ]}
    install -m 0444 LICENSE README.md $out/share/doc/hangar/
    cat > $out/share/doc/hangar/MODIFICATIONS <<EOF
    This is a modified version of Hangar ${base final}, https://github.com/ismetozalp/hangar
    The changes: https://github.com/TheDirepack/hangar/compare/v${base final}...${revision}
    EOF
    runHook postInstall
  '';

  # The tests above run before these changes, because they pin the defaults of upstream.
  doInstallCheck = true;
  installCheckPhase = ''
    runHook preInstallCheck
    bash ${./shipped.sh} $out
    runHook postInstallCheck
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
