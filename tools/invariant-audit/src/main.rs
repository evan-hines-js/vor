//! Source-level review candidates, never a proof of invalid or valid states.
use std::{error::Error, fs, io::Write, path::Path};
use syn::{spanned::Spanned, visit::Visit};

mod coverage;
mod decoders;

#[derive(serde::Serialize)]
struct Finding {
    file: String,
    line: usize,
    column: usize,
    rule: &'static str,
    confidence: &'static str,
    symbol: String,
    review: &'static str,
}

#[derive(Default)]
struct Audit {
    file: String,
    findings: Vec<Finding>,
}

// Explicitly reviewed plaintext/key owners. This is a policy registry, not
// a baseline of current findings: adding a forbidden implementation fails.
const SENSITIVE: &[(&str, &[&str])] = &[
    ("crates/vor-core/src/text.rs", &["VisibleText"]),
    ("crates/vor-core/src/vault.rs", &["EntryValue"]),
    ("crates/vor-app/src/values.rs", &["Text", "Document"]),
    ("crates/vor-keys/src/lib.rs", &["MasterKey", "EntrySealKey"]),
];

// The one place that reads where the computer keeps a person's files, so
// the portable build writes nothing there (`vor-desktop/src/footprint.rs`),
// and the installed home folder it takes (`vor-app/src/diagnostics.rs`).
const PLATFORM_PATH_READERS: &[&str] = &[
    "crates/vor-desktop/src/footprint.rs",
    "crates/vor-app/src/diagnostics.rs",
];
const PLATFORM_VARIABLES: &[&str] = &[
    "HOME",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "TMPDIR",
    "XDG_CONFIG_HOME",
    "XDG_CACHE_HOME",
    "XDG_DATA_HOME",
    "XDG_STATE_HOME",
    "XDG_RUNTIME_DIR",
];
const PLATFORM_FUNCTIONS: &[&str] = &[
    "temp_dir",
    "home_dir",
    "data_dir",
    "cache_dir",
    "config_dir",
];

fn restricted_trait(name: &syn::Ident, derived: bool) -> bool {
    [
        "Serialize",
        "Display",
        "Deref",
        "DerefMut",
        "AsRef",
        "AsMut",
        "Borrow",
        "BorrowMut",
    ]
    .iter()
    .any(|blocked| name == *blocked)
        || (derived && name == "Debug")
}

fn named(ty: &syn::Type, name: &str) -> bool {
    matches!(ty, syn::Type::Path(path) if path.path.segments.last().is_some_and(|part| part.ident == name))
}

fn primitive(ty: &syn::Type) -> bool {
    match ty {
        syn::Type::Array(_) | syn::Type::Slice(_) => true,
        syn::Type::Reference(reference) => primitive(&reference.elem),
        syn::Type::Tuple(tuple) => tuple.elems.iter().any(primitive),
        syn::Type::Path(path) => path.path.segments.iter().any(|segment| {
            ["u8", "u16", "u32", "u64", "u128", "usize", "i8", "i16", "i32", "i64",
                "i128", "isize", "f32", "f64", "bool", "String", "str"]
                .iter().any(|name| segment.ident == *name)
                || matches!(&segment.arguments, syn::PathArguments::AngleBracketed(args)
                    if args.args.iter().any(|arg| matches!(arg, syn::GenericArgument::Type(ty) if primitive(ty))))
        }),
        _ => false,
    }
}

fn test_only(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|attr| {
        attr.path().is_ident("test")
            || (attr.path().is_ident("cfg")
                && attr
                    .parse_args::<syn::Path>()
                    .is_ok_and(|path| path.is_ident("test")))
    })
}

impl Audit {
    fn sensitive(&self, name: &syn::Ident) -> bool {
        SENSITIVE.iter().any(|(file, names)| {
            *file == self.file && names.iter().any(|candidate| name == *candidate)
        })
    }

    /// A platform folder read outside the reviewed readers: a policy
    /// violation, since the portable build must write nothing there.
    fn platform_path(&mut self, span: proc_macro2::Span, symbol: String) {
        if PLATFORM_PATH_READERS.contains(&self.file.as_str()) {
            return;
        }
        self.emit(span, "platform-path", symbol,
            "Only the footprint reads where the computer keeps a person's files; take the path from it.");
        self.findings
            .last_mut()
            .expect("emit added a finding")
            .confidence = "policy-violation";
    }

    fn violation(&mut self, span: proc_macro2::Span, name: &syn::Ident) {
        self.emit(span, "sensitive-implicit-exposure", name.to_string(),
            "Sensitive owners must not implicitly expose or serialize plaintext. Use an explicit reviewed boundary adapter; manual redacted Debug is permitted.");
        self.findings
            .last_mut()
            .expect("emit added a finding")
            .confidence = "policy-violation";
    }

    fn derives(&mut self, name: &syn::Ident, attrs: &[syn::Attribute]) {
        if !self.sensitive(name) {
            return;
        }
        for attr in attrs.iter().filter(|attr| attr.path().is_ident("derive")) {
            if let Ok(paths) = attr.parse_args_with(
                syn::punctuated::Punctuated::<syn::Path, syn::Token![,]>::parse_terminated,
            ) {
                for path in paths {
                    if path
                        .segments
                        .last()
                        .is_some_and(|part| restricted_trait(&part.ident, true))
                    {
                        self.violation(path.span(), name);
                    }
                }
            }
        }
    }

    fn emit(
        &mut self,
        span: proc_macro2::Span,
        rule: &'static str,
        symbol: String,
        review: &'static str,
    ) {
        let position = span.start();
        self.findings.push(Finding {
            file: self.file.clone(),
            line: position.line,
            column: position.column + 1,
            rule,
            confidence: "candidate",
            symbol,
            review,
        });
    }

    fn signature(&mut self, signature: &syn::Signature) {
        for input in &signature.inputs {
            if let syn::FnArg::Typed(argument) = input {
                if primitive(&argument.ty) {
                    self.emit(argument.span(), "primitive-boundary", signature.ident.to_string(),
                        "Does this argument need a validated domain type? Raw codecs and unrestricted data may be appropriate.");
                }
            }
        }
        if let syn::ReturnType::Type(_, ty) = &signature.output {
            if primitive(ty) {
                self.emit(
                    ty.span(),
                    "primitive-return",
                    signature.ident.to_string(),
                    "Does the result discard an invariant or expose raw representation?",
                );
            }
        }
    }

    fn fields(&mut self, name: &syn::Ident, fields: &syn::Fields, enum_variant: bool) {
        let mut options = 0;
        for field in fields {
            if named(&field.ty, "Option") {
                options += 1;
            }
            if named(&field.ty, "bool") {
                self.emit(
                    field.span(),
                    "boolean-state",
                    name.to_string(),
                    "Is this independent data, or a lifecycle state better expressed by an enum?",
                );
            }
            if (enum_variant || !matches!(field.vis, syn::Visibility::Inherited))
                && primitive(&field.ty)
            {
                self.emit(
                    field.span(),
                    "primitive-field",
                    name.to_string(),
                    "Can callers construct invalid domain values through this exposed field?",
                );
            }
        }
        if options > 1 {
            self.emit(name.span(), "optional-combinations", name.to_string(),
                "Are all combinations of these optional fields meaningful? Consider an enum for dependent presence.");
        }
    }
}

impl<'ast> Visit<'ast> for Audit {
    fn visit_item_impl(&mut self, node: &'ast syn::ItemImpl) {
        if test_only(&node.attrs) {
            return;
        }
        if let (Some((_, trait_path, _)), syn::Type::Path(owner)) =
            (&node.trait_, node.self_ty.as_ref())
        {
            if let (Some(trait_name), Some(owner_name)) =
                (trait_path.segments.last(), owner.path.segments.last())
            {
                if self.sensitive(&owner_name.ident) && restricted_trait(&trait_name.ident, false) {
                    self.violation(node.span(), &owner_name.ident);
                }
            }
        }
        syn::visit::visit_item_impl(self, node);
    }
    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        if !test_only(&node.attrs) {
            syn::visit::visit_item_mod(self, node);
        }
    }
    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        if test_only(&node.attrs) {
            return;
        }
        if !matches!(node.vis, syn::Visibility::Inherited) {
            self.signature(&node.sig);
        }
        syn::visit::visit_item_fn(self, node);
    }
    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        if test_only(&node.attrs) {
            return;
        }
        if !matches!(node.vis, syn::Visibility::Inherited) {
            self.signature(&node.sig);
        }
        syn::visit::visit_impl_item_fn(self, node);
    }
    fn visit_trait_item_fn(&mut self, node: &'ast syn::TraitItemFn) {
        self.signature(&node.sig);
        syn::visit::visit_trait_item_fn(self, node);
    }
    fn visit_item_struct(&mut self, node: &'ast syn::ItemStruct) {
        if test_only(&node.attrs) {
            return;
        }
        self.derives(&node.ident, &node.attrs);
        self.fields(&node.ident, &node.fields, false);
        syn::visit::visit_item_struct(self, node);
    }
    fn visit_item_enum(&mut self, node: &'ast syn::ItemEnum) {
        if test_only(&node.attrs) {
            return;
        }
        self.derives(&node.ident, &node.attrs);
        for variant in &node.variants {
            self.fields(
                &variant.ident,
                &variant.fields,
                !matches!(node.vis, syn::Visibility::Inherited),
            );
        }
        syn::visit::visit_item_enum(self, node);
    }
    fn visit_lit_str(&mut self, node: &'ast syn::LitStr) {
        let value = node.value();
        if PLATFORM_VARIABLES.contains(&value.as_str()) {
            self.platform_path(node.span(), value);
        }
    }
    fn visit_expr_path(&mut self, node: &'ast syn::ExprPath) {
        if let Some(last) = node.path.segments.last() {
            if PLATFORM_FUNCTIONS.iter().any(|name| last.ident == *name) {
                self.platform_path(node.span(), last.ident.to_string());
            }
        }
        syn::visit::visit_expr_path(self, node);
    }
    fn visit_expr_cast(&mut self, node: &'ast syn::ExprCast) {
        self.emit(node.span(), "unchecked-cast", "as".into(),
            "Check range, truncation and signedness at this conversion; pointer and proven widening casts may be appropriate.");
        syn::visit::visit_expr_cast(self, node);
    }
}

/// Policy paths use one spelling on every host, including Windows.
fn policy_path(path: &Path) -> String {
    path.components()
        .map(|part| part.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/")
}

fn scan(path: &Path, root: &Path, findings: &mut Vec<Finding>) -> Result<(), Box<dyn Error>> {
    if path.symlink_metadata()?.file_type().is_symlink() {
        return Ok(());
    }
    if path.is_dir() {
        let mut children = fs::read_dir(path)?
            .map(|entry| entry.map(|entry| entry.path()))
            .collect::<Result<Vec<_>, _>>()?;
        children.sort();
        for child in children {
            scan(&child, root, findings)?;
        }
    } else if path.extension().is_some_and(|extension| extension == "rs") {
        let source = fs::read_to_string(path)?;
        let syntax =
            syn::parse_file(&source).map_err(|error| format!("{}: {error}", path.display()))?;
        let mut audit = Audit {
            file: policy_path(path.strip_prefix(root)?),
            findings: Vec::new(),
        };
        audit.visit_file(&syntax);
        findings.extend(audit.findings);
    }
    Ok(())
}

fn main() -> Result<std::process::ExitCode, Box<dyn Error>> {
    let mut check = false;
    let mut security_check = false;
    let mut root = None;
    for argument in std::env::args_os().skip(1) {
        if argument == "--check" {
            check = true;
        } else if argument == "--security-check" {
            security_check = true;
        } else if argument.to_string_lossy().starts_with('-') || root.is_some() {
            return Err(
                "usage: vor-invariant-audit [--check] [--security-check] [repository-root]".into(),
            );
        } else {
            root = Some(std::path::PathBuf::from(argument));
        }
    }
    let root = match root {
        Some(root) => root,
        None => std::env::current_dir()?,
    };
    let mut crates = fs::read_dir(root.join("crates"))?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<Result<Vec<_>, _>>()?;
    crates.sort();
    let mut findings = Vec::new();
    for krate in crates {
        if krate
            .file_name()
            .is_some_and(|name| name == "vor-test-fixtures" || name == "vor-sim")
        {
            continue;
        }
        let src = krate.join("src");
        if src.is_dir() {
            scan(&src, &root, &mut findings)?;
        }
    }
    findings.extend(coverage::check(&root));
    findings.extend(decoders::check(&root));
    let stdout = std::io::stdout();
    let mut output = stdout.lock();
    let count = findings.len();
    let violations = findings
        .iter()
        .filter(|finding| finding.confidence == "policy-violation")
        .count();
    for finding in findings {
        serde_json::to_writer(&mut output, &finding)?;
        writeln!(output)?;
    }
    output.flush()?;
    eprintln!(
        "{count} invariant review candidates; no semantic safety proof or suppression baseline"
    );
    Ok(
        if (check && count != 0) || (security_check && violations != 0) {
            std::process::ExitCode::FAILURE
        } else {
            std::process::ExitCode::SUCCESS
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_paths_match_the_security_policy_on_every_platform() {
        let path = Path::new("crates")
            .join("vor-app")
            .join("src")
            .join("values.rs");
        let mut audit = Audit {
            file: policy_path(&path),
            findings: Vec::new(),
        };
        audit.visit_file(&syn::parse_file("#[derive(Debug)] struct Text(String);").unwrap());
        assert!(audit
            .findings
            .iter()
            .any(|finding| finding.confidence == "policy-violation"));
    }

    fn rules(source: &str) -> Vec<&'static str> {
        let mut audit = Audit::default();
        audit.visit_file(&syn::parse_file(source).expect("fixture parses"));
        audit
            .findings
            .into_iter()
            .map(|finding| finding.rule)
            .collect()
    }

    #[test]
    fn sensitive_policy_blocks_implicit_traits_but_allows_redacted_debug() {
        let mut audit = Audit {
            file: "crates/vor-app/src/values.rs".into(),
            findings: Vec::new(),
        };
        audit.visit_file(&syn::parse_file("#[derive(Debug, serde::Serialize)] struct Text(String); impl AsRef<str> for Text { fn as_ref(&self) -> &str { &self.0 } }").unwrap());
        assert_eq!(
            audit
                .findings
                .iter()
                .filter(|finding| finding.confidence == "policy-violation")
                .count(),
            3
        );
        let mut permitted = Audit {
            file: "crates/vor-core/src/text.rs".into(),
            findings: Vec::new(),
        };
        permitted.visit_file(&syn::parse_file("struct VisibleText(String); impl std::fmt::Debug for VisibleText { fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str(\"[REDACTED]\") } }").unwrap());
        assert!(permitted
            .findings
            .iter()
            .all(|finding| finding.confidence != "policy-violation"));
    }

    #[test]
    fn exposes_arrays_nested_primitives_and_trait_parameters() {
        let found = rules(
            "pub struct Raw { pub id: [u8;32] } trait Port { fn accept(&self, n: Option<u64>); }",
        );
        assert_eq!(found, ["primitive-field", "primitive-boundary"]);
    }

    #[test]
    fn detects_state_combinations_and_casts_without_claiming_defects() {
        let found = rules("struct State { active: bool, a: Option<Key>, b: Option<Key> } fn f(n: u64) { let _ = n as u8; }");
        assert_eq!(
            found,
            ["boolean-state", "optional-combinations", "unchecked-cast"]
        );
    }

    #[test]
    fn platform_paths_are_read_only_by_the_footprint() {
        let source = "fn home() -> Option<std::ffi::OsString> { std::env::var_os(\"HOME\") } fn scratch() -> std::path::PathBuf { std::env::temp_dir() }";
        let mut elsewhere = Audit {
            file: "crates/vor-vault/src/location.rs".into(),
            findings: Vec::new(),
        };
        elsewhere.visit_file(&syn::parse_file(source).unwrap());
        let violations: Vec<_> = elsewhere
            .findings
            .iter()
            .filter(|finding| finding.confidence == "policy-violation")
            .map(|finding| finding.rule)
            .collect();
        assert_eq!(violations, ["platform-path", "platform-path"]);
        let mut footprint = Audit {
            file: "crates/vor-desktop/src/footprint.rs".into(),
            findings: Vec::new(),
        };
        footprint.visit_file(&syn::parse_file(source).unwrap());
        assert!(footprint
            .findings
            .iter()
            .all(|finding| finding.confidence != "policy-violation"));
    }

    #[test]
    fn skips_test_modules_and_keeps_validated_private_representation_quiet() {
        assert!(
            rules("pub struct Count(u64); #[cfg(test)] mod tests { pub fn raw(n: u64) {} }")
                .is_empty()
        );
    }
}
