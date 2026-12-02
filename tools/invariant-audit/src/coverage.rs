//! Fail closed when the sensitive-owner policy no longer names real owners.
use super::{test_only, Finding, SENSITIVE};
use std::{collections::BTreeMap, fs, path::Path};
use syn::visit::Visit;

#[derive(Default)]
struct Declarations(BTreeMap<String, Vec<proc_macro2::Span>>);

impl<'ast> Visit<'ast> for Declarations {
    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        if !test_only(&node.attrs) {
            syn::visit::visit_item_mod(self, node);
        }
    }

    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        if !test_only(&node.attrs) {
            syn::visit::visit_item_fn(self, node);
        }
    }

    fn visit_item_impl(&mut self, node: &'ast syn::ItemImpl) {
        if !test_only(&node.attrs) {
            syn::visit::visit_item_impl(self, node);
        }
    }

    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        if !test_only(&node.attrs) {
            syn::visit::visit_impl_item_fn(self, node);
        }
    }

    fn visit_item_struct(&mut self, node: &'ast syn::ItemStruct) {
        if !test_only(&node.attrs) {
            self.0
                .entry(node.ident.to_string())
                .or_default()
                .push(node.ident.span());
            syn::visit::visit_item_struct(self, node);
        }
    }

    fn visit_item_enum(&mut self, node: &'ast syn::ItemEnum) {
        if !test_only(&node.attrs) {
            self.0
                .entry(node.ident.to_string())
                .or_default()
                .push(node.ident.span());
            syn::visit::visit_item_enum(self, node);
        }
    }
}

fn finding(
    file: &str,
    owner: &str,
    line: usize,
    rule: &'static str,
    review: &'static str,
) -> Finding {
    Finding {
        file: file.to_owned(),
        line,
        column: 1,
        rule,
        confidence: "policy-violation",
        symbol: owner.to_owned(),
        review,
    }
}

fn check_source(file: &str, owners: &[&str], source: &str) -> Vec<Finding> {
    let syntax = match syn::parse_file(source) {
        Ok(syntax) => syntax,
        Err(error) => {
            return vec![finding(
                file,
                "registry source",
                error.span().start().line,
                "registry-source-unparsed",
                "The registered source cannot be parsed; sensitive-owner coverage is not established.",
            )];
        }
    };
    let mut declared = Declarations::default();
    declared.visit_file(&syntax);
    owners
        .iter()
        .filter_map(|owner| match declared.0.get(*owner).map(Vec::as_slice) {
            Some([_]) => None,
            Some(spans) => Some(finding(
                file,
                owner,
                spans.first().map_or(1, |span| span.start().line),
                "registry-owner-ambiguous",
                "Multiple declarations match this registered owner. Review its identity and update the policy; do not silently drop protection.",
            )),
            None => Some(finding(
                file,
                owner,
                1,
                "registry-owner-missing",
                "The registered sensitive owner was moved, renamed or removed. Review its replacement and update the policy explicitly.",
            )),
        })
        .collect()
}

fn checked_file(root: &Path, file: &str, owners: &[&str]) -> Vec<Finding> {
    // The scanner skips symlinks, including directory symlinks. Do not let a
    // registry check read through a path the actual trait audit never scans.
    let mut path = root.to_path_buf();
    for component in Path::new(file).components() {
        path.push(component);
        if !fs::symlink_metadata(&path).is_ok_and(|metadata| !metadata.file_type().is_symlink()) {
            return vec![finding(
                file,
                "registry source",
                1,
                "registry-source-unavailable",
                "A registered source or ancestor is missing, unreadable or symlinked, so the policy cannot cover it.",
            )];
        }
    }
    match fs::read_to_string(path) {
        Ok(source) => check_source(file, owners, &source),
        Err(_) => vec![finding(
            file,
            "registry source",
            1,
            "registry-source-unavailable",
            "A registered source cannot be read, so the policy cannot cover it.",
        )],
    }
}

fn in_scanned_scope(file: &str) -> bool {
    let parts: Vec<_> = file.split('/').collect();
    matches!(parts.as_slice(), ["crates", krate, "src", tail @ ..]
        if *krate != "vor-sim" && *krate != "vor-test-fixtures"
            && !tail.is_empty() && Path::new(file).extension().is_some_and(|extension| extension == "rs")
            && parts.iter().all(|part| !part.is_empty() && *part != "." && *part != ".."))
}

pub(super) fn check(root: &Path) -> Vec<Finding> {
    SENSITIVE
        .iter()
        .flat_map(|(file, owners)| {
            if in_scanned_scope(file) { checked_file(root, file, owners) }
            else { vec![finding(file, "registry source", 1, "registry-source-outside-scope",
                "The registered source is outside the production scanner scope; protection is not established.")] }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_paths_must_belong_to_the_production_scan() {
        assert!(in_scanned_scope("crates/vor-core/src/text.rs"));
        assert!(in_scanned_scope("crates/vor-app/src/nested/value.rs"));
        for excluded in [
            "vendor/lib.rs",
            "crates/vor-sim/src/lib.rs",
            "crates/vor-test-fixtures/src/lib.rs",
            "crates/vor-core/tests/value.rs",
            "crates/vor-core/src/../tests/value.rs",
            "crates/vor-core/src/value.txt",
        ] {
            assert!(!in_scanned_scope(excluded), "{excluded}");
        }
    }

    #[test]
    fn registry_requires_each_owner_once_in_the_scanned_source() {
        let valid = "mod private { struct Text(String); enum Document { Text(Text) } }";
        assert!(check_source("source.rs", &["Text", "Document"], valid).is_empty());
        let missing = check_source("source.rs", &["Text", "Document"], "struct Renamed;");
        assert_eq!(missing.len(), 2);
        assert!(missing
            .iter()
            .all(|row| row.rule == "registry-owner-missing"));
        let duplicate = check_source(
            "source.rs",
            &["Text"],
            "struct Text; mod nested { struct Text; }",
        );
        assert_eq!(duplicate.len(), 1);
        assert_eq!(duplicate[0].rule, "registry-owner-ambiguous");
    }

    #[test]
    fn test_only_declarations_and_aliases_do_not_restore_coverage() {
        let source = "#[cfg(test)] mod tests { struct Text; } type Text = String;";
        assert_eq!(
            check_source("source.rs", &["Text"], source)[0].rule,
            "registry-owner-missing"
        );
        let source = "struct Text; #[cfg(test)] mod tests { struct Text; }";
        assert!(check_source("source.rs", &["Text"], source).is_empty());
        assert_eq!(
            check_source("source.rs", &["Text"], "struct")[0].rule,
            "registry-source-unparsed"
        );
    }

    #[test]
    fn missing_registered_files_fail_closed() {
        let root = tempfile::tempdir().unwrap();
        assert_eq!(
            checked_file(root.path(), "missing.rs", &["Text"])[0].rule,
            "registry-source-unavailable"
        );
    }

    #[cfg(unix)]
    #[test]
    fn source_and_ancestor_symlinks_cannot_satisfy_coverage() {
        use std::os::unix::fs::symlink;
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join("real")).unwrap();
        fs::write(root.path().join("real/source.rs"), "struct Text;").unwrap();
        symlink(root.path().join("real"), root.path().join("alias")).unwrap();
        symlink(
            root.path().join("real/source.rs"),
            root.path().join("source.rs"),
        )
        .unwrap();
        for file in ["alias/source.rs", "source.rs"] {
            assert_eq!(
                checked_file(root.path(), file, &["Text"])[0].rule,
                "registry-source-unavailable"
            );
        }
        assert!(checked_file(root.path(), "real/source.rs", &["Text"]).is_empty());
    }
}
