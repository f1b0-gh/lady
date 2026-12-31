{ pkgs }:

# Use the same compiler as rust-toolchain.toml in development and CI.
# The separate image toolchains retain their existing catalogue identities.
pkgs.stdenv.mkDerivation {
  pname = "ladyshell-rust-toolchain";
  version = "1.101.0";
  # Official channel-rust-1.101.0.toml, dated 2026-12-24.
  # Manifest SHA-256: b750ac42a1da37e4f7cb272b27926dccfd7832a5c502ec5706a4bb9c6e1f441f.
  srcs = map (component: pkgs.fetchurl {
    url = "https://static.rust-lang.org/dist/2026-12-24/${component.name}-1.101.0-x86_64-unknown-linux-gnu.tar.xz";
    inherit (component) sha256;
  }) [
    { name = "rustc"; sha256 = "e4b015cbd2cc8abd44ab79e97f813e9f6053069ef1cb3093829d2f25e1a6baed"; }
    { name = "cargo"; sha256 = "3e345d27736d3fd84da125f6d9023c493bceaa3a8a6d5007cb3988a28fbca20e"; }
    { name = "rust-std"; sha256 = "6114df92459b012144a6cdefd7779549344a115cb145d55541a51cba7719b3b4"; }
    { name = "rustfmt"; sha256 = "e7e9e6336f64abfb6931ebf86fe53f0f5a335d9f839b7e0f8e0a50ad2ea98e05"; }
    { name = "clippy"; sha256 = "f5c4516c2e69d95a10ee2103d723470654b9b8ab17c499827736df52299ea40f"; }
  ];
  sourceRoot = ".";
  nativeBuildInputs = [ pkgs.autoPatchelfHook ];
  buildInputs = [ pkgs.stdenv.cc.cc.lib pkgs.zlib ];
  dontConfigure = true;
  dontBuild = true;
  dontStrip = true;
  installPhase = ''
    runHook preInstall
    for component in */install.sh; do
      bash "$component" --prefix="$out" --disable-ldconfig
    done
    runHook postInstall
  '';
  doInstallCheck = true;
  installCheckPhase = ''
    test "$($out/bin/rustc --version | cut -d ' ' -f 2)" = 1.101.0
    test "$($out/bin/cargo --version | cut -d ' ' -f 2)" = 1.101.0
    $out/bin/rustfmt --version
    $out/bin/clippy-driver --version
  '';
}
