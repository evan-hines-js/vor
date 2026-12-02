#!/bin/sh
# Build the stick image and boot it in QEMU as a real computer would: UEFI
# firmware, the image attached as a USB stick, no network device. SYSTEM
# picks the architecture (aarch64-linux by default). On macOS the build
# runs in the nixos/nix container, which builds Linux natively; the store
# persists in the vor-stick-nix volume.
#
# The stick QEMU writes to is a copy kept in $STICK_OUT (nix/stick/result
# by default), so the vault on its data partition survives between runs.
# A new image replaces the copy, and with it the vault on it.
# DISPLAY_MODE=none boots without a window, with a QEMU monitor socket at
# $STICK_OUT/monitor.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
system=${SYSTEM:-aarch64-linux}
out_dir=${STICK_OUT:-$here/result}
mkdir -p "$out_dir"

if [ "$(uname -s)" = Darwin ]; then
	built=$(docker run --rm -v vor-stick-nix:/nix -v "$repo":/src -v "$out_dir":/out -w /src \
		-e NIX_CONFIG="$(printf 'experimental-features = nix-command flakes\nsandbox = false\nfilter-syscalls = false\nmax-jobs = auto')" \
		nixos/nix sh -c '
			git config --global --add safe.directory "*"
			built=$(nix build --no-link --print-out-paths "git+file:///src?dir=nix/stick#packages.'"$system"'.default")
			cp -L "$built/stick.img" /out/stick.img.new
			echo "$built"')
else
	built=$(nix build --no-link --print-out-paths "git+file://$repo?dir=nix/stick#packages.$system.default")
	cp -L "$built/stick.img" "$out_dir/stick.img.new"
fi
if [ "$(cat "$out_dir/stick.source" 2>/dev/null)" != "$built" ]; then
	echo "A new image: the stick copy and the vault on it start fresh." >&2
	mv "$out_dir/stick.img.new" "$out_dir/stick.img"
	chmod u+w "$out_dir/stick.img"
	echo "$built" > "$out_dir/stick.source"
else
	rm -f "$out_dir/stick.img.new"
fi

case ${DISPLAY_MODE:-window} in
none) display="-display none -monitor unix:$out_dir/monitor,server,nowait" ;;
*) case $(uname -s) in Darwin) display="-display cocoa" ;; *) display="-display gtk" ;; esac ;;
esac
stick="-device qemu-xhci -drive if=none,id=stick,format=raw,file=$out_dir/stick.img -device usb-storage,drive=stick,bootindex=0"
devices="-device virtio-gpu-pci -device virtio-keyboard-pci -device virtio-tablet-pci"

case $system in
aarch64-linux)
	firmware=$(dirname "$(command -v qemu-system-aarch64)")/../share/qemu/edk2-aarch64-code.fd
	case $(uname -s) in Darwin) accel=hvf ;; *) accel=kvm ;; esac
	# The kernel reads a device tree, not ACPI: without acpi=off the firmware
	# hands it ACPI tables alone and it finds no hardware.
	# shellcheck disable=SC2086
	exec qemu-system-aarch64 -M virt,acpi=off -cpu host -accel "${ACCEL:-$accel}" -smp 4 -m 4096 \
		-drive if=pflash,format=raw,readonly=on,file="$firmware" \
		-nic none -no-reboot -serial stdio $display $devices $stick
	;;
x86_64-linux)
	firmware=$(dirname "$(command -v qemu-system-x86_64)")/../share/qemu/edk2-x86_64-code.fd
	# shellcheck disable=SC2086
	exec qemu-system-x86_64 -smp 4 -m 4096 \
		-drive if=pflash,format=raw,readonly=on,file="$firmware" \
		-nic none -no-reboot -serial stdio $display $devices $stick
	;;
*)
	echo "unknown system: $system" >&2
	exit 2
	;;
esac
