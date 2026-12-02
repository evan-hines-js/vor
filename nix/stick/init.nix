# The root's /init, linked statically, with every program it starts fixed
# at build time.
{
  pkgsStatic,
  makeFontsConf,
  dejavu_fonts,
  eudev,
  seatd,
  cage,
  vor,
}:
let
  fonts = makeFontsConf { fontDirectories = [ dejavu_fonts ]; };
in
pkgsStatic.stdenv.mkDerivation {
  name = "vor-stick-init";
  src = ./init.c;
  dontUnpack = true;
  buildPhase = ''
    runHook preBuild
    $CC -O2 -Wall -Wextra -Werror -static -o init "$src" \
      -DUDEVD='"${eudev}/bin/udevd"' \
      -DUDEVADM='"${eudev}/bin/udevadm"' \
      -DSEATD='"${seatd.bin or seatd}/bin/seatd"' \
      -DFONTS_CONF='"${fonts}"' \
      -DCAGE='"${cage}/bin/cage"' \
      -DVOR='"${vor}/bin/vor-desktop"'
    runHook postBuild
  '';
  installPhase = ''
    runHook preInstall
    install -D init "$out/init"
    runHook postInstall
  '';
  passthru.runtime = [
    eudev
    (seatd.bin or seatd)
    cage
    vor
    fonts
  ];
}
