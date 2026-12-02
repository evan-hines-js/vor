//! The `KeePass` import boundary (`vor_app::keepass::open`): any bytes, opened
//! with the fixtures' password, are refused with a typed reason, or become a
//! plan whose summary counts what it saves and never reuses a taken key.
//! The header check runs before the parser derives a key, so mutated key
//! derivation settings never get past it.
#![no_main]
vor_fuzz::cap_allocations!();
use libfuzzer_sys::fuzz_target;
use std::{collections::BTreeSet, sync::OnceLock};
use vor_app::keepass::Credentials;

/// The fixtures' password, decoded the way the command decodes it.
fn credentials() -> &'static Credentials {
    static CREDENTIALS: OnceLock<vor_app::keepass::Import> = OnceLock::new();
    CREDENTIALS
        .get_or_init(|| {
            let request = vor_app::refusal::decode_value(&serde_json::json!({
                "kind": "import_keepass",
                "vault": "private",
                "database": "/fuzz.kdbx",
                "password": "a friendly KeePass password",
            }))
            .expect("an import command");
            let vor_app::Request::Change(change) = request else {
                panic!("an import is a change");
            };
            let vor_app::ChangeRequest::File(vor_app::FileChange::ImportKeepass(import)) = *change
            else {
                panic!("an import");
            };
            import
        })
        .credentials()
}

fuzz_target!(|input: &[u8]| {
    let taken = BTreeSet::from(["Bank".to_owned()]);
    match vor_app::keepass::open(input, credentials(), taken) {
        Ok(plan) => {
            let summary = serde_json::to_value(plan.summary()).expect("a summary encodes");
            for renamed in summary["renamed"].as_array().expect("renames") {
                assert_ne!(renamed["to"], "Bank");
                assert_ne!(renamed["from"], renamed["to"]);
            }
            assert!(summary["entries"].as_u64().is_some());
        }
        Err(refusal) => assert!(!refusal.to_string().is_empty()),
    }
});
