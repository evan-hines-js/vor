# Stage 1, linked statically with the root's verity root hash, salt and
# size, packed as the initramfs the kernel image carries.
{
  pkgsStatic,
  runCommand,
  cpio,
  rootfs,
}:
let
  stage1 = pkgsStatic.stdenv.mkDerivation {
    name = "vor-stick-stage1";
    src = ./stage1.c;
    dontUnpack = true;
    buildPhase = ''
      runHook preBuild
      $CC -O2 -Wall -Wextra -Werror -static -o init "$src" \
        -DROOT_HASH="\"$(tr -d '\n' < ${rootfs}/root-hash)\"" \
        -DSALT='"${rootfs.salt}"' \
        -DDATA_BLOCKS="\"$(tr -d '\n' < ${rootfs}/data-blocks)\""
      runHook postBuild
    '';
    installPhase = ''
      runHook preInstall
      install -D init "$out/init"
      runHook postInstall
    '';
  };
in
runCommand "vor-stick-stage1.cpio" { nativeBuildInputs = [ cpio ]; } ''
  mkdir root
  install -m 0755 ${stage1}/init root/init
  touch -h -d @1 root root/init
  (cd root && find . -print0 | LC_ALL=C sort -z \
    | cpio --null --create --format=newc --reproducible --owner=0:0) > "$out"
''
