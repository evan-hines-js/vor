//! Registered untrusted decoders must forbid unsafe code, deny the specified
//! panic-prone patterns, and name a fuzz target. This checks enforcement and
//! registration, not a transitive no-panic proof or a completed fuzz run.
//!
//! A decoding crate states `#![forbid(unsafe_code)]` in its own `lib.rs`
//! and keeps `[lints] workspace = true`. Each registered decoder names its
//! module, the decoder symbol in it and the fuzz target that drives it. A
//! registered module must carry the no-panic lint set ([`NO_PANIC`]);
//! missing enforcement is a policy violation, with no queued exemption.
//! Every `borsh`, `serde_json` or `tls_codec` decode
//! call in a decoding crate's library code sits in a registered decoder's
//! module, or in a module that reads only this device's own sealed store,
//! listed with its reason.
use super::Finding;
use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
};
use syn::visit::Visit;

/// The lints a decode module denies, so untrusted bytes cannot reach a
/// panic, an unchecked index or a silent conversion.
pub(super) const NO_PANIC: [&str; 7] = [
    "indexing_slicing",
    "arithmetic_side_effects",
    "unwrap_used",
    "expect_used",
    "panic",
    "unreachable",
    "as_conversions",
];

/// One registered decoder.
pub(super) struct Decoder {
    /// The module file, from the repository root.
    pub(super) module: &'static str,
    /// The decoder: `Type::function`, a free function, or a decoded type.
    pub(super) symbol: &'static str,
    /// The fuzz target in `fuzz/fuzz_targets/<target>.rs`.
    pub(super) target: &'static str,
}

/// A module that decodes only bytes this device sealed or produced itself.
pub(super) struct Local {
    pub(super) module: &'static str,
    pub(super) reason: &'static str,
}

pub(super) struct Registry {
    /// Crates that decode untrusted bytes, by directory under `crates/`.
    pub(super) crates: &'static [&'static str],
    pub(super) decoders: &'static [Decoder],
    pub(super) local: &'static [Local],
}

const fn linted(module: &'static str, symbol: &'static str, target: &'static str) -> Decoder {
    Decoder {
        module,
        symbol,
        target,
    }
}

const fn local(module: &'static str, reason: &'static str) -> Local {
    Local { module, reason }
}

pub(super) const REGISTRY: Registry = Registry {
    crates: &[
        "vor-ids",
        "vor-core",
        "vor-crypto",
        "vor-keys",
        "vor-vault",
        "vor-files",
        "vor-bundle",
        "vor-gossip",
        "vor-onion",
        "vor-overlay",
        "vor-app",
    ],
    decoders: &[
        linted(
            "crates/vor-vault/src/connection/frame.rs",
            "PeerFrame::decode",
            "peer_frame",
        ),
        linted("crates/vor-vault/src/protocol.rs", "Payload", "peer_frame"),
        linted(
            "crates/vor-crypto/src/commit.rs",
            "MembershipCommit::decode",
            "membership_commit",
        ),
        linted("crates/vor-crypto/src/welcome.rs", "Welcome", "welcome"),
        linted("crates/vor-onion/src/bridges.rs", "TorEntry::parse", "bridges"),
        linted(
            "crates/vor-crypto/src/connection/hello.rs",
            "Hello::decode",
            "hello",
        ),
        linted("crates/vor-crypto/src/noise/handshake.rs", "accept", "noise_handshake"),
        linted("crates/vor-crypto/src/noise/receive.rs", "Receiver", "noise_transport"),
        linted("crates/vor-files/src/record/decode.rs", "RecordPath", "record_open"),
        linted(
            "crates/vor-crypto/src/split.rs",
            "UnverifiedSplit::decode",
            "hello",
        ),
        linted(
            "crates/vor-crypto/src/pairing.rs",
            "SignedAccessRequest::decode",
            "access_request",
        ),
        linted(
            "crates/vor-crypto/src/pairing.rs",
            "SignedAccessGrant::decode",
            "access_grant",
        ),
        linted(
            "crates/vor-crypto/src/pairing/invitation.rs",
            "Invitation::decode",
            "invitation",
        ),
        linted(
            "crates/vor-crypto/src/membership.rs",
            "MembershipRequest",
            "membership_records",
        ),
        linted(
            "crates/vor-crypto/src/approvals.rs",
            "SignedApprovalRequest::decode",
            "approvals",
        ),
        linted("crates/vor-crypto/src/approvals.rs", "Approval::decode", "approvals"),
        linted("crates/vor-crypto/src/keys.rs", "KeyGrant::decode", "key_grant"),
        linted("crates/vor-crypto/src/lag.rs", "SignedLagNotice::decode", "lag_notice"),
        linted(
            "crates/vor-crypto/src/prune_ask.rs",
            "SignedPruneAsk::decode",
            "prune_ask",
        ),
        linted(
            "crates/vor-core/src/vault/decode.rs",
            "SealedVersion::decode",
            "entry_version",
        ),
        linted(
            "crates/vor-vault/src/location/header.rs",
            "Header::decode",
            "vault_header",
        ),
        linted("crates/vor-vault/src/backup.rs", "Verified", "backup"),
        linted(
            "crates/vor-files/src/payload.rs",
            "SignedDescriptor::parse",
            "descriptor",
        ),
        linted(
            "crates/vor-files/src/payload.rs",
            "SignedHoldings::parse",
            "holdings",
        ),
        linted("crates/vor-files/src/transfer.rs", "receive", "download_answer"),
        linted("crates/vor-bundle/src/wire.rs", "receive", "bundle"),
        linted("crates/vor-bundle/src/pairing.rs", "Pairings::decode", "bundle"),
        linted("crates/vor-crypto/src/prune_relay.rs", "PruneRelay::decode", "prune_history"),
        linted("crates/vor-bundle/src/prune_request.rs", "PruneRequest::decode", "prune_history"),
        linted("crates/vor-crypto/src/policy_batch.rs", "PolicyBatch::decode", "prune_history"),
        linted("crates/vor-app/src/refusal.rs", "decode", "stdio_request"),
        linted("crates/vor-app/src/values.rs", "classify", "entry_value"),
        linted(
            "crates/vor-app/src/native_secrets.rs",
            "Desk",
            "desk_request",
        ),
    ],
    local: &[
        local("crates/vor-crypto/src/policy_checkpoint.rs",
            "policy checkpoint inside this home's authenticated KeptApprovals setting; peer policy arrives only as verified commit batches"),
        local("crates/vor-vault/src/approve/carried.rs",
            "prune observation receipts in this device's authenticated private-vault setting, never imported from a peer"),
        local(
            "crates/vor-crypto/src/lib.rs",
            "MLS state this device sealed under its master key (unseal_borsh)",
        ),
        local(
            "crates/vor-vault/src/store/vault/invitations.rs",
            "rows of this device's own SQLCipher store",
        ),
        local(
            "crates/vor-vault/src/store/vault/membership.rs",
            "rows of this device's own SQLCipher store",
        ),
        local(
            "crates/vor-app/src/cleaner.rs",
            "the chosen cleaner program, a setting sealed in this home",
        ),
        local(
            "crates/vor-app/src/shortcuts.rs",
            "pins and recent entries, a setting sealed in this home",
        ),
        local(
            "crates/vor-app/src/bundles.rs",
            "the authority's custody record, a setting sealed in this home",
        ),
        local(
            "crates/vor-vault/src/recovery.rs",
            "a snapshot this device sealed under its master key",
        ),
        local(
            "crates/vor-vault/src/home.rs",
            "home records sealed under the home's root key, opened before decoding",
        ),
        local(
            "crates/vor-vault/src/erasure.rs",
            "the erasure journal this device writes in a vault folder: bounded before decoding, and every name checked to be one plain name in that folder before use",
        ),
        local(
            "crates/vor-onion/src/tor_state.rs",
            "relay choices sealed in this device's own vault settings, never synced",
        ),
        local(
            "crates/vor-app/src/bridges.rs",
            "bridge settings sealed in this device's own vault settings, never synced",
        ),
    ],
};

/// What a decoder-registry finding says is wrong.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Rule {
    UnsafeAllowed,
    LintsLocal,
    ModuleUnavailable,
    PanicsUnlinted,
    SymbolMissing,
    SymbolAmbiguous,
    TargetMissing,
    TargetSilent,
    Unregistered,
}

impl Rule {
    pub(super) fn name(self) -> &'static str {
        match self {
            Self::UnsafeAllowed => "decoder-unsafe-allowed",
            Self::LintsLocal => "decoder-lints-local",
            Self::ModuleUnavailable => "decoder-module-unavailable",
            Self::PanicsUnlinted => "decoder-panics-unlinted",
            Self::SymbolMissing => "decoder-symbol-missing",
            Self::SymbolAmbiguous => "decoder-symbol-ambiguous",
            Self::TargetMissing => "decoder-target-missing",
            Self::TargetSilent => "decoder-target-silent",
            Self::Unregistered => "decoder-unregistered",
        }
    }

    fn review(self) -> &'static str {
        match self {
            Self::UnsafeAllowed => "A decoding crate must state #![forbid(unsafe_code)] in its own lib.rs, so a local lint override cannot let unsafe code onto a decode path.",
            Self::LintsLocal => "A decoding crate must keep [lints] workspace = true in its Cargo.toml.",
            Self::ModuleUnavailable => "A registered module, or a module a decoding crate declares, cannot be read or parsed, so the decoder policy cannot cover it.",
            Self::PanicsUnlinted => "A registered decode module must deny the no-panic lints: indexing, arithmetic, unwrap, expect, panic, unreachable and as conversions.",
            Self::SymbolMissing => "The registered decoder was moved, renamed or removed. Register its replacement explicitly.",
            Self::SymbolAmbiguous => "More than one declaration matches the registered decoder. Name it exactly.",
            Self::TargetMissing => "Every registered decoder needs a fuzz target under fuzz/fuzz_targets.",
            Self::TargetSilent => "The decoder's fuzz target does not name the decoder, so it may not drive it.",
            Self::Unregistered => "A decode call in a decoding crate's library code sits outside every registered decoder module. Register the decoder with a fuzz target, or list the module as decoding only this device's own sealed data.",
        }
    }
}

fn finding(file: &str, line: usize, rule: Rule, confidence: &'static str, symbol: &str) -> Finding {
    Finding {
        file: file.to_owned(),
        line,
        column: 1,
        rule: rule.name(),
        confidence,
        symbol: symbol.to_owned(),
        review: rule.review(),
    }
}

fn violation(file: &str, line: usize, rule: Rule, symbol: &str) -> Finding {
    finding(file, line, rule, "policy-violation", symbol)
}

/// The no-panic lints a file's own inner attributes deny or forbid.
fn denied_lints(syntax: &syn::File) -> BTreeSet<String> {
    let mut lints = BTreeSet::new();
    for attr in &syntax.attrs {
        if !(attr.path().is_ident("deny") || attr.path().is_ident("forbid")) {
            continue;
        }
        if let Ok(paths) = attr.parse_args_with(
            syn::punctuated::Punctuated::<syn::Path, syn::Token![,]>::parse_terminated,
        ) {
            for path in paths {
                let segments: Vec<String> = path
                    .segments
                    .iter()
                    .map(|segment| segment.ident.to_string())
                    .collect();
                if let [tool, lint] = segments.as_slice() {
                    if tool == "clippy" {
                        lints.insert(lint.clone());
                    }
                }
            }
        }
    }
    lints
}

/// Whether an item is compiled only for tests or test fixtures.
pub(super) fn test_or_fixture_only(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|attr| {
        if attr.path().is_ident("test") {
            return true;
        }
        if !attr.path().is_ident("cfg") {
            return false;
        }
        let Ok(tokens) = attr.parse_args::<proc_macro2::TokenStream>() else {
            return false;
        };
        let text = tokens.to_string();
        let words: Vec<&str> = text
            .split(|c: char| !(c.is_alphanumeric() || c == '_' || c == '-' || c == '"'))
            .filter(|word| !word.is_empty())
            .collect();
        !words.contains(&"not") && (words.contains(&"test") || words.contains(&"\"test-utils\""))
    })
}

/// Where a decoder symbol is declared in a file, outside test code.
#[derive(Default)]
struct Symbols {
    /// `Type::function` for functions in impl blocks, `function` for free
    /// functions, `Type` for structs and enums, and `Type::try_from` for a
    /// `TryFrom` impl.
    declared: Vec<(String, usize)>,
}

fn impl_owner(node: &syn::ItemImpl) -> Option<String> {
    match node.self_ty.as_ref() {
        syn::Type::Path(path) => path
            .path
            .segments
            .last()
            .map(|segment| segment.ident.to_string()),
        _ => None,
    }
}

impl<'ast> Visit<'ast> for Symbols {
    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        if !test_or_fixture_only(&node.attrs) {
            syn::visit::visit_item_mod(self, node);
        }
    }
    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        if !test_or_fixture_only(&node.attrs) {
            self.declared.push((
                node.sig.ident.to_string(),
                node.sig.ident.span().start().line,
            ));
        }
    }
    fn visit_item_impl(&mut self, node: &'ast syn::ItemImpl) {
        if test_or_fixture_only(&node.attrs) {
            return;
        }
        let Some(owner) = impl_owner(node) else {
            return;
        };
        for item in &node.items {
            if let syn::ImplItem::Fn(function) = item {
                if !test_or_fixture_only(&function.attrs) {
                    self.declared.push((
                        format!("{owner}::{}", function.sig.ident),
                        function.sig.ident.span().start().line,
                    ));
                }
            }
        }
    }
    fn visit_item_struct(&mut self, node: &'ast syn::ItemStruct) {
        if !test_or_fixture_only(&node.attrs) {
            self.declared
                .push((node.ident.to_string(), node.ident.span().start().line));
        }
    }
    fn visit_item_enum(&mut self, node: &'ast syn::ItemEnum) {
        if !test_or_fixture_only(&node.attrs) {
            self.declared
                .push((node.ident.to_string(), node.ident.span().start().line));
        }
    }
}

/// Decode calls of `borsh`, `serde_json` and `tls_codec` in library code.
#[derive(Default)]
struct DecodeCalls(Vec<(String, usize)>);

fn decode_path(segments: &[String]) -> bool {
    match segments {
        [.., krate, function] if krate == "borsh" => {
            function.starts_with("from_") || function == "try_from_slice"
        }
        [.., krate, function] if krate == "serde_json" => function.starts_with("from_"),
        [.., _, function] if function == "try_from_slice" => true,
        _ => segments
            .iter()
            .any(|segment| segment.starts_with("tls_deserialize")),
    }
}

impl<'ast> Visit<'ast> for DecodeCalls {
    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        if !test_or_fixture_only(&node.attrs) {
            syn::visit::visit_item_mod(self, node);
        }
    }
    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        if !test_or_fixture_only(&node.attrs) {
            syn::visit::visit_item_fn(self, node);
        }
    }
    fn visit_item_impl(&mut self, node: &'ast syn::ItemImpl) {
        if !test_or_fixture_only(&node.attrs) {
            syn::visit::visit_item_impl(self, node);
        }
    }
    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        if !test_or_fixture_only(&node.attrs) {
            syn::visit::visit_impl_item_fn(self, node);
        }
    }
    fn visit_expr_path(&mut self, node: &'ast syn::ExprPath) {
        let segments: Vec<String> = node
            .path
            .segments
            .iter()
            .map(|segment| segment.ident.to_string())
            .collect();
        if decode_path(&segments) {
            self.0.push((
                segments.join("::"),
                node.path
                    .segments
                    .first()
                    .map_or(1, |segment| segment.ident.span().start().line),
            ));
        }
        syn::visit::visit_expr_path(self, node);
    }
    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        let method = node.method.to_string();
        if method.starts_with("tls_deserialize") || method == "try_from_slice" {
            self.0.push((method, node.method.span().start().line));
        }
        syn::visit::visit_expr_method_call(self, node);
    }
}

/// The library modules of one crate, from `lib.rs` through every `mod`
/// declaration that is not test-only.
#[derive(Default)]
struct ModuleTree {
    files: Vec<PathBuf>,
}

/// The directory a file's child modules live in.
fn child_directory(file: &Path) -> PathBuf {
    let parent = file.parent().map_or_else(PathBuf::new, Path::to_path_buf);
    match file.file_stem().and_then(|stem| stem.to_str()) {
        Some(stem) if !matches!(stem, "lib" | "mod" | "main") => parent.join(stem),
        _ => parent,
    }
}

fn path_attribute(attrs: &[syn::Attribute]) -> Option<String> {
    attrs.iter().find_map(|attr| match &attr.meta {
        syn::Meta::NameValue(value) if value.path.is_ident("path") => match &value.value {
            syn::Expr::Lit(syn::ExprLit {
                lit: syn::Lit::Str(text),
                ..
            }) => Some(text.value()),
            _ => None,
        },
        _ => None,
    })
}

impl ModuleTree {
    fn walk(&mut self, file: &Path) -> Result<(), String> {
        let source = fs::read_to_string(file).map_err(|_| file.display().to_string())?;
        let syntax = syn::parse_file(&source).map_err(|_| file.display().to_string())?;
        self.files.push(file.to_path_buf());
        let directory = file.parent().map_or_else(PathBuf::new, Path::to_path_buf);
        self.items(&syntax.items, &child_directory(file), &directory)
    }

    fn items(
        &mut self,
        items: &[syn::Item],
        children: &Path,
        directory: &Path,
    ) -> Result<(), String> {
        for item in items {
            let syn::Item::Mod(module) = item else {
                continue;
            };
            if test_or_fixture_only(&module.attrs) {
                continue;
            }
            let name = module.ident.to_string();
            if let Some((_, inner)) = &module.content {
                self.items(inner, &children.join(&name), directory)?;
                continue;
            }
            let flat = children.join(format!("{name}.rs"));
            let file = if let Some(path) = path_attribute(&module.attrs) {
                directory.join(path)
            } else if flat.is_file() {
                flat
            } else {
                children.join(&name).join("mod.rs")
            };
            self.walk(&file)?;
        }
        Ok(())
    }
}

fn relative(root: &Path, file: &Path) -> String {
    super::policy_path(file.strip_prefix(root).unwrap_or(file))
}

fn read(root: &Path, file: &str) -> Option<syn::File> {
    let source = fs::read_to_string(root.join(file)).ok()?;
    syn::parse_file(&source).ok()
}

fn crate_rules(root: &Path, krate: &str, findings: &mut Vec<Finding>) {
    let lib = format!("crates/{krate}/src/lib.rs");
    let forbidden = read(root, &lib).is_some_and(|syntax| {
        syntax.attrs.iter().any(|attr| {
            attr.path().is_ident("forbid")
                && attr
                    .parse_args::<syn::Path>()
                    .is_ok_and(|path| path.is_ident("unsafe_code"))
        })
    });
    if !forbidden {
        findings.push(violation(&lib, 1, Rule::UnsafeAllowed, krate));
    }
    let manifest = format!("crates/{krate}/Cargo.toml");
    let workspace_lints = fs::read_to_string(root.join(&manifest)).is_ok_and(|text| {
        let mut lines = text.lines().map(str::trim);
        lines.any(|line| line == "[lints]")
            && lines
                .take_while(|line| !line.starts_with('['))
                .any(|line| line.replace(' ', "") == "workspace=true")
    });
    if !workspace_lints {
        findings.push(violation(&manifest, 1, Rule::LintsLocal, krate));
    }
}

/// A fuzz target's code without its comments, so a comment naming a
/// decoder does not count as driving it.
fn code(text: &str) -> String {
    text.lines()
        .map(|line| line.split_once("//").map_or(line, |(code, _)| code))
        .collect::<Vec<_>>()
        .join("\n")
}

fn word(text: &str, symbol: &str) -> bool {
    text.match_indices(symbol).any(|(start, _)| {
        let before = text[..start].chars().next_back();
        let after = text[start + symbol.len()..].chars().next();
        !before.is_some_and(|c| c.is_alphanumeric() || c == '_')
            && !after.is_some_and(|c| c.is_alphanumeric() || c == '_')
    })
}

fn decoder_rules(root: &Path, decoder: &Decoder, findings: &mut Vec<Finding>) {
    let Some(syntax) = read(root, decoder.module) else {
        findings.push(violation(
            decoder.module,
            1,
            Rule::ModuleUnavailable,
            decoder.symbol,
        ));
        return;
    };
    let lints = denied_lints(&syntax);
    let unlinted = NO_PANIC.iter().any(|lint| !lints.contains(*lint));
    if unlinted {
        findings.push(violation(
            decoder.module,
            1,
            Rule::PanicsUnlinted,
            decoder.symbol,
        ));
    }
    let mut symbols = Symbols::default();
    symbols.visit_file(&syntax);
    let matches: Vec<usize> = symbols
        .declared
        .iter()
        .filter(|(name, _)| name == decoder.symbol)
        .map(|(_, line)| *line)
        .collect();
    match matches.as_slice() {
        [_] => {}
        [] => findings.push(violation(
            decoder.module,
            1,
            Rule::SymbolMissing,
            decoder.symbol,
        )),
        [first, ..] => findings.push(violation(
            decoder.module,
            *first,
            Rule::SymbolAmbiguous,
            decoder.symbol,
        )),
    }
    let target = format!("fuzz/fuzz_targets/{}.rs", decoder.target);
    match fs::read_to_string(root.join(&target)) {
        Ok(text) if word(&code(&text), decoder.symbol) => {}
        Ok(_) => findings.push(violation(&target, 1, Rule::TargetSilent, decoder.symbol)),
        Err(_) => findings.push(violation(&target, 1, Rule::TargetMissing, decoder.symbol)),
    }
}

fn unregistered_rules(root: &Path, registry: &Registry, krate: &str, findings: &mut Vec<Finding>) {
    let mut tree = ModuleTree::default();
    let lib = root.join(format!("crates/{krate}/src/lib.rs"));
    if let Err(file) = tree.walk(&lib) {
        findings.push(violation(
            &relative(root, Path::new(&file)),
            1,
            Rule::ModuleUnavailable,
            krate,
        ));
        return;
    }
    for file in &tree.files {
        let name = relative(root, file);
        let registered = registry
            .decoders
            .iter()
            .any(|decoder| decoder.module == name)
            || registry.local.iter().any(|local| local.module == name);
        if registered {
            continue;
        }
        let Some(syntax) = read(root, &name) else {
            continue;
        };
        let mut calls = DecodeCalls::default();
        calls.visit_file(&syntax);
        for (call, line) in calls.0 {
            findings.push(violation(&name, line, Rule::Unregistered, &call));
        }
    }
}

pub(super) fn check_registry(root: &Path, registry: &Registry) -> Vec<Finding> {
    let mut findings = Vec::new();
    for krate in registry.crates {
        crate_rules(root, krate, &mut findings);
        unregistered_rules(root, registry, krate, &mut findings);
    }
    for decoder in registry.decoders {
        decoder_rules(root, decoder, &mut findings);
    }
    for entry in registry.local {
        if entry.reason.trim().is_empty() || read(root, entry.module).is_none() {
            findings.push(violation(
                entry.module,
                1,
                Rule::ModuleUnavailable,
                "local decoder",
            ));
        }
    }
    findings
}

pub(super) fn check(root: &Path) -> Vec<Finding> {
    check_registry(root, &REGISTRY)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LINTED: &str = "#![deny(clippy::indexing_slicing, clippy::arithmetic_side_effects, clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::unreachable, clippy::as_conversions)]\n";

    /// A one-crate repository: `vor-x` with a `wire` module that decodes
    /// `Frame` and a fuzz target `frame` that names it.
    struct Fixture(tempfile::TempDir);

    impl Fixture {
        fn new() -> Self {
            let fixture = Self(tempfile::tempdir().expect("a temporary repository"));
            fixture.write(
                "crates/vor-x/Cargo.toml",
                "[package]\nname = \"vor-x\"\n\n[lints]\nworkspace = true\n",
            );
            fixture.write(
                "crates/vor-x/src/lib.rs",
                "//! Fixture.\n#![forbid(unsafe_code)]\nmod wire;\n#[cfg(test)]\nmod tests;\n",
            );
            fixture.write(
                "crates/vor-x/src/wire.rs",
                &format!("{LINTED}pub struct Frame;\nimpl Frame {{ pub fn decode(b: &[u8]) -> Option<Self> {{ borsh::from_slice(b).ok() }} }}\n"),
            );
            fixture.write(
                "crates/vor-x/src/tests.rs",
                "fn decodes() { let _: u8 = borsh::from_slice(&[0]).unwrap(); }\n",
            );
            fixture.write(
                "fuzz/fuzz_targets/frame.rs",
                "fuzz_target!(|data: &[u8]| { let _ = vor_x::Frame::decode(data); });\n",
            );
            fixture
        }

        fn write(&self, file: &str, text: &str) {
            let path = self.0.path().join(file);
            fs::create_dir_all(path.parent().expect("a parent")).expect("a directory");
            fs::write(path, text).expect("a fixture file");
        }

        fn rules(&self, registry: &Registry) -> Vec<(&'static str, &'static str)> {
            check_registry(self.0.path(), registry)
                .into_iter()
                .map(|finding| (finding.rule, finding.confidence))
                .collect()
        }
    }

    const CRATES: &[&str] = &["vor-x"];
    const FRAME: &[Decoder] = &[linted("crates/vor-x/src/wire.rs", "Frame::decode", "frame")];
    const REGISTERED: Registry = Registry {
        crates: CRATES,
        decoders: FRAME,
        local: &[],
    };

    #[test]
    fn a_registered_linted_fuzzed_decoder_passes() {
        assert_eq!(Fixture::new().rules(&REGISTERED), []);
    }

    #[test]
    fn decoder_registry_fails_without_forbid_unsafe() {
        let fixture = Fixture::new();
        fixture.write("crates/vor-x/src/lib.rs", "mod wire;\n");
        assert_eq!(
            fixture.rules(&REGISTERED),
            [(Rule::UnsafeAllowed.name(), "policy-violation")]
        );
    }

    #[test]
    fn decoder_registry_fails_with_local_lints() {
        let fixture = Fixture::new();
        fixture.write(
            "crates/vor-x/Cargo.toml",
            "[package]\nname = \"vor-x\"\n\n[lints.rust]\nunsafe_code = \"allow\"\n",
        );
        assert_eq!(
            fixture.rules(&REGISTERED),
            [(Rule::LintsLocal.name(), "policy-violation")]
        );
    }

    #[test]
    fn every_required_decoder_lint_is_mandatory() {
        for missing in NO_PANIC {
            let fixture = Fixture::new();
            let retained = NO_PANIC
                .iter()
                .filter(|lint| **lint != missing)
                .map(|lint| format!("clippy::{lint}"))
                .collect::<Vec<_>>()
                .join(", ");
            fixture.write("crates/vor-x/src/wire.rs", &format!(
                "#![deny({retained})]\npub struct Frame; impl Frame {{ pub fn decode(_: &[u8]) {{}} }}\n"));
            assert_eq!(
                fixture.rules(&REGISTERED),
                [(Rule::PanicsUnlinted.name(), "policy-violation")],
                "{missing}"
            );
        }
    }

    #[test]
    fn decoder_registry_fails_without_the_no_panic_lints() {
        let fixture = Fixture::new();
        fixture.write(
            "crates/vor-x/src/wire.rs",
            "#![deny(clippy::indexing_slicing)]\npub struct Frame;\nimpl Frame { pub fn decode(b: &[u8]) -> Option<Self> { borsh::from_slice(b).ok() } }\n",
        );
        assert_eq!(
            fixture.rules(&REGISTERED),
            [(Rule::PanicsUnlinted.name(), "policy-violation")]
        );
    }

    #[test]
    fn decoder_registry_fails_without_a_fuzz_target() {
        let fixture = Fixture::new();
        fs::remove_file(fixture.0.path().join("fuzz/fuzz_targets/frame.rs")).expect("removed");
        assert_eq!(
            fixture.rules(&REGISTERED),
            [(Rule::TargetMissing.name(), "policy-violation")]
        );
        fixture.write(
            "fuzz/fuzz_targets/frame.rs",
            "// Drives Frame::decode.\nfuzz_target!(|data: &[u8]| { let _ = vor_x::Frame::decoded(data); });\n",
        );
        assert_eq!(
            fixture.rules(&REGISTERED),
            [(Rule::TargetSilent.name(), "policy-violation")]
        );
    }

    #[test]
    fn a_missing_or_ambiguous_decoder_symbol_fails() {
        let fixture = Fixture::new();
        fixture.write(
            "crates/vor-x/src/wire.rs",
            &format!(
                "{LINTED}pub struct Frame;\n#[cfg(test)]\nimpl Frame {{ fn decode() {{}} }}\n"
            ),
        );
        assert_eq!(
            fixture.rules(&REGISTERED),
            [(Rule::SymbolMissing.name(), "policy-violation")]
        );
        fixture.write(
            "crates/vor-x/src/wire.rs",
            &format!("{LINTED}pub struct Frame;\nimpl Frame {{ fn decode() {{}} }}\nmod again {{ impl super::Frame {{ fn decode() {{}} }} }}\n"),
        );
        assert_eq!(
            fixture.rules(&REGISTERED),
            [(Rule::SymbolAmbiguous.name(), "policy-violation")]
        );
    }

    #[test]
    fn an_unregistered_borsh_decode_in_a_decoding_crate_fails() {
        const STORE: &[Local] = &[local(
            "crates/vor-x/src/store.rs",
            "rows of this device's own sealed store",
        )];
        let fixture = Fixture::new();
        fixture.write(
            "crates/vor-x/src/lib.rs",
            "#![forbid(unsafe_code)]\nmod wire;\nmod store;\n#[cfg(test)]\nmod tests;\n",
        );
        fixture.write(
            "crates/vor-x/src/store.rs",
            "mod rows { pub fn row(b: &[u8]) -> u8 { borsh::from_slice(b).unwrap_or(0) } }\n#[cfg(feature = \"test-utils\")]\npub fn fixture(b: &[u8]) -> u8 { serde_json::from_slice(b).unwrap_or(0) }\n",
        );
        fixture.write("crates/vor-x/src/store/rows.rs", "pub fn unused() {}\n");
        assert_eq!(
            fixture.rules(&REGISTERED),
            [(Rule::Unregistered.name(), "policy-violation")]
        );
        assert_eq!(
            fixture.rules(&Registry {
                crates: CRATES,
                decoders: FRAME,
                local: STORE,
            }),
            []
        );
    }

    #[test]
    fn decode_calls_in_child_modules_are_found_through_the_module_tree() {
        let fixture = Fixture::new();
        fixture.write(
            "crates/vor-x/src/lib.rs",
            "#![forbid(unsafe_code)]\nmod wire;\nmod peer;\n",
        );
        fixture.write("crates/vor-x/src/peer.rs", "mod hello;\n");
        fixture.write(
            "crates/vor-x/src/peer/hello.rs",
            "pub fn hello(b: &[u8]) -> Option<u8> { serde_json::from_slice(b).ok() }\npub fn record(b: &[u8]) -> Option<u8> { u8::tls_deserialize_exact(b).ok() }\n",
        );
        let found = check_registry(fixture.0.path(), &REGISTERED);
        assert_eq!(
            found
                .iter()
                .map(|finding| (finding.file.as_str(), finding.rule))
                .collect::<Vec<_>>(),
            [
                ("crates/vor-x/src/peer/hello.rs", Rule::Unregistered.name()),
                ("crates/vor-x/src/peer/hello.rs", Rule::Unregistered.name()),
            ]
        );
    }

    #[test]
    fn the_repository_registry_names_real_modules() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let violations: Vec<_> = check(&root)
            .into_iter()
            .filter(|finding| finding.confidence == "policy-violation")
            .map(|finding| format!("{} {} {}", finding.file, finding.symbol, finding.rule))
            .collect();
        assert_eq!(violations, Vec::<String>::new());
    }
}
