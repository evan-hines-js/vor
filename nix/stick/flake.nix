{
  description = "Vor's offline boot stick: a kernel and init holding only what the offline Vor needs";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { nixpkgs, ... }:
    let
      systems = [
        "aarch64-linux"
        "x86_64-linux"
      ];
      each = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in
    {
      packages = each (
        pkgs:
        let
          vor = pkgs.callPackage ./vor.nix { };
          # The compositor without X11: wlroots and cage built with no
          # Xwayland, and no shell wrapper putting it on PATH.
          cage =
            (pkgs.cage.override {
              wlroots_0_20 = pkgs.wlroots_0_20.override { enableXWayland = false; };
            }).overrideAttrs
              (_: {
                postFixup = "";
              });
          init = pkgs.callPackage ./init.nix { inherit vor cage; };
          etc = pkgs.callPackage ./etc.nix { };
          rootfs = pkgs.callPackage ./rootfs.nix { inherit init etc; };
          stage1 = pkgs.callPackage ./stage1.nix { inherit rootfs; };
          kernel = pkgs.callPackage ./kernel.nix { initramfs = stage1; };
          image = pkgs.callPackage ./image.nix { inherit kernel rootfs; };
        in
        {
          inherit
            vor
            init
            rootfs
            kernel
            image
            ;
          default = image;
        }
      );
    };
}
