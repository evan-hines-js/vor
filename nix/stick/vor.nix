# The offline Vor desktop app: the `networked` feature off, so no Tor,
# Arti or gossip code is in the binary. Wrapped with a binary wrapper, so
# the image needs no shell to start it.
{
  lib,
  rustPlatform,
  pkg-config,
  perl,
  wrapGAppsHook3,
  makeBinaryWrapper,
  glib,
  gtk3,
  webkitgtk_4_1,
  libsoup_3,
  dbus,
  udev,
}:
let
  root = ../..;
in
rustPlatform.buildRustPackage {
  pname = "vor-desktop";
  version = "0.1.0";

  src = lib.fileset.toSource {
    inherit root;
    fileset = lib.fileset.unions [
      (root + "/Cargo.toml")
      (root + "/Cargo.lock")
      (root + "/.cargo")
      (root + "/crates")
      (root + "/tools")
      (root + "/vendor")
      (root + "/LICENSE")
    ];
  };
  cargoLock.lockFile = root + "/Cargo.lock";

  cargoBuildFlags = [
    "-p"
    "vor-desktop"
  ];
  buildNoDefaultFeatures = true;
  buildFeatures = [ "security-keys" ];
  doCheck = false;
  # Vor links its own bundled SQLCipher and patched OpenSSL
  # (vendor/openssl-src), as release builds do; nixpkgs' default would
  # swap both for the system libraries.
  dontCargoUseSystemLibs = true;

  nativeBuildInputs = [
    pkg-config
    perl
    (wrapGAppsHook3.override { makeWrapper = makeBinaryWrapper; })
  ];
  buildInputs = [
    glib
    gtk3
    webkitgtk_4_1
    libsoup_3
    dbus
    udev
  ];

  meta.mainProgram = "vor-desktop";
}
