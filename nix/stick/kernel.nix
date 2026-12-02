# The stick's kernel: `allnoconfig`, then exactly the options the files in
# kernel/ list. The build fails if any listed option is not in the final
# configuration, or if any option of kernel/denied.config is. Stage 1 is
# built in as its initramfs, so the one EFI image carries the root hash.
{
  stdenv,
  linuxPackages_latest,
  bc,
  bison,
  flex,
  perl,
  elfutils,
  initramfs,
}:
let
  linux = linuxPackages_latest.kernel;
  arch = stdenv.hostPlatform.linuxArch;
  image = if arch == "arm64" then "Image" else "bzImage";
in
stdenv.mkDerivation {
  pname = "vor-stick-kernel";
  inherit (linux) version src;

  nativeBuildInputs = [
    bc
    bison
    flex
    perl
    elfutils
  ];
  enableParallelBuilding = true;

  configurePhase = ''
    runHook preConfigure
    patchShebangs scripts
    cat ${./kernel/common.config} ${./kernel + "/${arch}.config"} > allowed.config
    echo 'CONFIG_INITRAMFS_SOURCE="${initramfs}"' >> allowed.config
    KCONFIG_ALLCONFIG=allowed.config make ARCH=${arch} allnoconfig
    missing=0
    while IFS= read -r option; do
      case "$option" in "" | "#"*) continue ;; esac
      if ! grep -qxF "$option" .config; then
        echo "not in the final configuration: $option" >&2
        missing=1
      fi
    done < allowed.config
    while IFS= read -r option; do
      case "$option" in "" | "#"*) continue ;; esac
      if grep -q "^$option=" .config; then
        echo "denied, yet in the final configuration: $option" >&2
        missing=1
      fi
    done < ${./kernel/denied.config}
    [ "$missing" = 0 ]
    runHook postConfigure
  '';

  buildPhase = ''
    runHook preBuild
    make ARCH=${arch} -j"$NIX_BUILD_CORES" ${image}
    runHook postBuild
  '';

  installPhase = ''
    runHook preInstall
    install -D arch/${arch}/boot/${image} "$out/${image}"
    install -D -m 0644 .config "$out/config"
    runHook postInstall
  '';
}
