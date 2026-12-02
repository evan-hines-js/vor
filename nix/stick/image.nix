# The stick as one disk image, written whole to a USB stick: a GPT disk
# with the EFI system partition holding the kernel (stage 1 and the root
# hash built in), the verified root, its hash tree, and an empty ext4 data
# partition owned by vor. Partition names are what stage 1 looks for;
# every identifier is fixed, so the image builds byte for byte the same.
{
  stdenv,
  runCommand,
  util-linux,
  dosfstools,
  mtools,
  e2fsprogs,
  kernel,
  rootfs,
}:
let
  arch = stdenv.hostPlatform.linuxArch;
  image = if arch == "arm64" then "Image" else "bzImage";
  efiName = if arch == "arm64" then "BOOTAA64.EFI" else "BOOTX64.EFI";
  # Discoverable Partitions Specification types for this architecture.
  rootType =
    if arch == "arm64" then
      "B921B045-1DF0-41C3-AF44-4C6F280D3FAE"
    else
      "4F68BCE3-E8CD-4DB1-96E7-FBCAF984B709";
  verityType =
    if arch == "arm64" then
      "DF3300CE-D69F-4C92-978C-9BFB0F38D820"
    else
      "2C7357ED-EBD2-46D9-AEC1-23D437EC2BF5";
  espMiB = 32;
  dataMiB = 512;
in
runCommand "vor-stick-image"
  {
    nativeBuildInputs = [
      util-linux
      dosfstools
      mtools
      e2fsprogs
    ];
  }
  ''
    mib() { echo $(( ($(stat -c %s "$1") + 1048575) / 1048576 )); }
    root_mib=$(mib ${rootfs}/root.squashfs)
    verity_mib=$(mib ${rootfs}/verity)

    mkfs.vfat -C -i 564f5231 -n VOR-EFI esp.img $((${toString espMiB} * 1024)) >/dev/null
    mmd -i esp.img ::/EFI ::/EFI/BOOT
    mcopy -i esp.img ${kernel}/${image} ::/EFI/BOOT/${efiName}

    mkdir data
    chmod 0700 data
    truncate -s ${toString dataMiB}M data.img
    E2FSPROGS_FAKE_TIME=1 mkfs.ext4 -q -F -L vor-data -m 0 \
      -U 6d1d3c1e-2b8a-4f6e-9c4a-566f72446174 \
      -E root_owner=1000:1000,hash_seed=6d1d3c1e-2b8a-4f6e-9c4a-566f72446174 \
      -d data data.img

    esp_start=1
    root_start=$((esp_start + ${toString espMiB}))
    verity_start=$((root_start + root_mib))
    data_start=$((verity_start + verity_mib))
    total=$((data_start + ${toString dataMiB} + 1))
    truncate -s ''${total}M stick.img
    sfdisk --quiet stick.img <<EOF
    label: gpt
    label-id: 566F7253-7469-636B-0000-000000000000
    unit: sectors
    first-lba: 2048
    start=$((esp_start * 2048)), size=$((${toString espMiB} * 2048)), type=C12A7328-F81F-11D2-BA4B-00A0C93EC93B, uuid=566F7253-7469-636B-0000-000000000001, name="vor-efi"
    start=$((root_start * 2048)), size=$((root_mib * 2048)), type=${rootType}, uuid=566F7253-7469-636B-0000-000000000002, name="vor-root"
    start=$((verity_start * 2048)), size=$((verity_mib * 2048)), type=${verityType}, uuid=566F7253-7469-636B-0000-000000000003, name="vor-verity"
    start=$((data_start * 2048)), size=$((${toString dataMiB} * 2048)), type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, uuid=566F7253-7469-636B-0000-000000000004, name="vor-data"
    EOF
    put() { dd if="$1" of=stick.img bs=1M seek="$2" conv=notrunc status=none; }
    put esp.img $esp_start
    put ${rootfs}/root.squashfs $root_start
    put ${rootfs}/verity $verity_start
    put data.img $data_start

    mkdir -p "$out"
    mv stick.img "$out/stick.img"
  ''
