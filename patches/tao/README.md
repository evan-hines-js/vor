# Tao: Windows drag coordinates

Baseline: published `tao` 0.38.1. Its archive SHA-256 is pinned in
`vendor/baselines.tsv`. The patch is licensed under Tao's Apache-2.0
license and has not been submitted upstream.

`WM_NCLBUTTONDOWN` takes packed signed screen coordinates, not a pointer
to a `POINTS` value. Patch 0001 encodes that value and adds regression
cases for zero, negative positions and signed coordinate boundaries.

Reference: https://learn.microsoft.com/en-us/windows/desktop/inputdev/wm-nclbuttondown

The old expression fails the extracted coordinate regression; the patched
source passes. These checks were made at 0.37.3; the patch itself is the same
at 0.38.0. The library and its tests cross-compiled for
`x86_64-pc-windows-msvc`. Native Windows execution remains a release gate.
Both the unpatched 0.37.3 baseline and patched source passed the macOS hidden-window lifecycle
probe, including worker-thread title, size and style access, drop and one
main-thread destruction callback. This is not a full native walkthrough.

Source review notes, of 0.37.3: the macOS change moves delegate ownership to typed,
retained, main-thread objects. Linux theme updates notify each window.
Android's timeout classification and optional Dock progress initialization
were not validated by the desktop lifecycle probe. No independent full-crate
security audit is claimed.
