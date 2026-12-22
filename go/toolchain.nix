{ fetchurl, stdenvNoCC }:

# NAS builds use CGO_ENABLED=0. Keep the official, hash-pinned Go toolchain
# intact instead of bootstrapping a compiler from source on every cache miss.
stdenvNoCC.mkDerivation (finalAttrs: {
  pname = "go";
  version = "1.27.5";

  inherit (stdenvNoCC.hostPlatform.go) GOOS GOARCH;
  src = fetchurl {
    url = "https://go.dev/dl/go${finalAttrs.version}.${finalAttrs.GOOS}-${finalAttrs.GOARCH}.tar.gz";
    sha256 = {
      linux-amd64 = "174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91";
      linux-arm64 = "6646f0fca41f88090aef3ebbfc2b93a80b33c329f16f8a140302809eea0ebbdb";
    }."${finalAttrs.GOOS}-${finalAttrs.GOARCH}" or (throw "Unsupported prebuilt Go host platform");
  };

  dontConfigure = true;
  dontBuild = true;
  dontStrip = true;
  dontPatchELF = true;
  installPhase = ''
    runHook preInstall
    mkdir -p "$out/share/go" "$out/bin"
    cp -a bin pkg src lib misc api doc go.env VERSION "$out/share/go"
    ln -s "$out/share/go/bin/"* "$out/bin/"
    runHook postInstall
  '';
  doInstallCheck = true;
  installCheckPhase = ''
    runHook preInstallCheck
    export GOTOOLCHAIN=local
    test "$("$out/bin/go" version)" = "go version go${finalAttrs.version} ${finalAttrs.GOOS}/${finalAttrs.GOARCH}"
    test "$("$out/bin/go" env GOROOT)" = "$out/share/go"
    export GOCACHE="$TMPDIR/go-cache"
    printf 'package main\nfunc main() {}\n' > smoke.go
    CGO_ENABLED=0 "$out/bin/go" build -o smoke smoke.go
    ./smoke
    runHook postInstallCheck
  '';
  meta = {
    mainProgram = "go";
    platforms = [ "x86_64-linux" "aarch64-linux" ];
  };
})
