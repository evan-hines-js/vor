# The stick's /etc: root and the user vor, and only the udev rules it
# needs, an allowlist like the kernel's. udev reads rules from /etc alone,
# never from its own store path.
{
  runCommand,
  writeText,
  eudev,
}:
let
  # Security keys belong to the vor group, so Vor reaches them without root.
  securityKeys = writeText "70-vor-security-keys.rules" ''
    SUBSYSTEM=="hidraw", ENV{ID_SECURITY_TOKEN}=="1", GROUP="vor", MODE="0660"
  '';
in
runCommand "vor-stick-etc" { } ''
  mkdir -p "$out/etc/udev/rules.d"
  printf 'root:x:0:0::/nonexistent:/nonexistent\nvor:x:1000:1000::/home/vor:/nonexistent\n' > "$out/etc/passwd"
  printf 'root:x:0:\nvor:x:1000:\n' > "$out/etc/group"
  # Keyboards and pointers (ID_INPUT, which libinput requires), and
  # security keys (ID_SECURITY_TOKEN).
  for rule in 60-input-id.rules 60-fido-id.rules; do
    install -m 0644 ${eudev}/var/lib/udev/rules.d/$rule "$out/etc/udev/rules.d/$rule"
  done
  install -m 0644 ${securityKeys} "$out/etc/udev/rules.d/70-vor-security-keys.rules"
''
