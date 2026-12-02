# Wry: private GTK views retain their supplied context

Baseline: published `wry` 0.57.2; its archive SHA-256 is pinned in
`vendor/baselines.tsv`. The patch is licensed under Wry's MIT OR Apache-2.0
license. It has not yet been submitted upstream.

The original incognito implementation discarded the supplied context, including
its explicit automation configuration. Enabling automation on the replacement
also fails because WebKit permits only one active automation context.

Use the construct-only `WebKitWebView:is-ephemeral` property instead. WebKit
creates an independent ephemeral data manager for each private view, regardless
of its context's data manager; private views never persist website data. The
supplied context remains responsible for automation and custom protocols. Clear
browsing data through the view's manager, as the cookie operations already do.
Automation remains controlled by the supplied context's explicit opt-in.

Reference: https://webkitgtk.org/reference/webkit2gtk/2.42.3/property.WebView.is-ephemeral.html

The Linux native desktop memory campaign passed with this revision, including
initial session creation, repeated window replacement on lock, unlock, native
secret entry, reveal/hide, clipboard copy and final lock. This validates the
tested GTK/WebKit configuration; broader platform and release gates remain.
The earlier context-transfer revision was replaced, not retained.

Patch 0002 declares the build script’s existing `macos_12_unavailable` cfg
for rustc’s configuration checking. It changes no platform behavior and adds
no lint suppression.
