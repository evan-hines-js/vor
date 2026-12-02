# The stick's root: a read-only squashfs holding /init, /etc and the Nix
# store paths of every program it starts, and its dm-verity hash tree. The
# root hash, salt and size go to stage 1, which opens the root only
# through verity. Owners, order, times and the salt are fixed, so the root
# builds byte for byte the same.
{
  runCommand,
  closureInfo,
  squashfsTools,
  cryptsetup,
  init,
  etc,
}:
let
  closure = closureInfo { rootPaths = init.runtime; };
  # Fixed, so the same root always has the same hash.
  salt = "766f722d737469636b2d726f6f742d76657269747920736f6d652073616c7421";
in
runCommand "vor-stick-rootfs"
  {
    nativeBuildInputs = [
      squashfsTools
      cryptsetup
    ];
    passthru = { inherit salt; };
  }
  ''
    mkdir -p root/nix/store root/dev root/proc root/sys root/run root/tmp root/home/vor
    install -m 0755 ${init}/init root/init
    cp -r ${etc}/etc root/etc
    while IFS= read -r path; do
      cp -a "$path" root/nix/store/
    done < ${closure}/store-paths
    chmod -R u+w root
    mkdir -p "$out"
    # SOURCE_DATE_EPOCH, which Nix sets, fixes every time in the image.
    mksquashfs root "$out/root.squashfs" -noappend -comp zstd -all-root \
      -no-xattrs -quiet
    size=$(stat -c %s "$out/root.squashfs")
    if [ $((size % 4096)) -ne 0 ]; then
      echo "the root is not a whole number of 4096-byte blocks" >&2
      exit 1
    fi
    echo $((size / 4096)) > "$out/data-blocks"
    veritysetup format --no-superblock --salt=${salt} \
      --data-block-size=4096 --hash-block-size=4096 \
      --root-hash-file="$out/root-hash" \
      "$out/root.squashfs" "$out/verity"
  ''
