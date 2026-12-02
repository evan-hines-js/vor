# Clipboard plugin without image support

Base: published tauri-plugin-clipboard-manager 2.5.0, plugins-workspace
commit `44293a5722efcaf27060504e63b17aeba721b40f`.
Upstream: https://github.com/tauri-apps/plugins-workspace, under
`plugins/clipboard-manager`. Not yet submitted.

Apply with `git am` from the stated base.

1. Make clipboard image support an optional feature. A default-on `image`
   feature enables arboard's `image-data`; arboard's own defaults are off.
   Without it, desktop `read_image` and `write_image` return
   `Error::Clipboard`, as they do on mobile. The command list and generated
   permissions are unchanged.

Vor's desktop shell copies, reads, and clears text only, and builds the
plugin with `default-features = false`, so arboard compiles no `image`
decoders (PNG and TIFF).

These dependency sources retain their upstream MIT OR Apache-2.0 licenses.
