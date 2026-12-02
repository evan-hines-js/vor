//! The person's bridge settings: bridge lines and transport program lines,
//! as typed into the Bridges dialog, sent in a `set_bridges` request, or read
//! back from the vault, through the one parser `TorEntry::parse`. The input
//! is two parts (`vor_fuzz::parts`), the bridge text then the program text.
//! Accepted settings read back as text that parses to the same entry.
#![no_main]
vor_fuzz::cap_allocations!();
use libfuzzer_sys::fuzz_target;
use vor_onion::bridges::{TorEntry, MAX_BRIDGES, MAX_PROGRAMS};

fuzz_target!(|data: &[u8]| {
    let parts = vor_fuzz::parts(data);
    let text = |index: usize| std::str::from_utf8(parts.get(index).copied().unwrap_or_default());
    let (Ok(bridges), Ok(programs)) = (text(0), text(1)) else {
        return;
    };
    let Ok(entry) = TorEntry::parse(bridges, programs) else {
        return;
    };
    let (bridges, programs) = (entry.bridges_text(), entry.programs_text());
    assert!(bridges.lines().count() <= MAX_BRIDGES);
    assert!(programs.lines().count() <= MAX_PROGRAMS);
    match &entry {
        TorEntry::Direct => assert!(bridges.is_empty() && programs.is_empty()),
        TorEntry::Bridges(_) => assert!(!bridges.is_empty()),
    }
    let again = TorEntry::parse(&bridges, &programs).expect("accepted settings parse again");
    assert_eq!(again, entry);
    assert_eq!(again.bridges_text(), bridges);
    assert_eq!(again.programs_text(), programs);
});
