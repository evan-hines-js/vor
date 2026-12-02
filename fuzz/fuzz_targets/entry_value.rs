//! An opened entry value, which any writing member chose: the one
//! classification of vault values (`classify`), which hands an ordinary
//! entry's bytes to the JSON document decoder in the process holding the
//! vault's keys.
#![no_main]
vor_fuzz::cap_allocations!();
use libfuzzer_sys::fuzz_target;
use vor_app::values::classify;
use vor_core::vault::{EntryPath, EntryValue};

fuzz_target!(|bytes: &[u8]| {
    let Ok(value) = EntryValue::new(bytes.to_vec()) else {
        return;
    };
    let name = EntryPath::new("Work/Email".to_owned()).expect("a plain entry name");
    let _ = classify(&name, &value);
});
