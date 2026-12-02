//! The one capability table and the one-byte level encoding.
use vor_core::vault::{AccessLevel, Capability, MemberAccess};

const LEVELS: [AccessLevel; 5] = [
    AccessLevel::Admin,
    AccessLevel::Member(MemberAccess::ReadWrite),
    AccessLevel::Member(MemberAccess::Contributor),
    AccessLevel::Member(MemberAccess::ReadOnly),
    AccessLevel::Member(MemberAccess::Mailbox),
];
const CAPABILITIES: [Capability; 6] = [
    Capability::Read,
    Capability::Add,
    Capability::EditOwn,
    Capability::EditAny,
    Capability::Administer,
    Capability::Relay,
];

#[test]
fn each_level_allows_exactly_its_row_of_the_table() {
    let table = [
        [true, true, true, true, true, true],
        [true, true, true, true, false, true],
        [true, true, true, false, false, true],
        [true, false, false, false, false, false],
        [false, false, false, false, false, true],
    ];
    for (level, row) in LEVELS.into_iter().zip(table) {
        for (capability, allowed) in CAPABILITIES.into_iter().zip(row) {
            assert_eq!(
                level.allows(capability),
                allowed,
                "{level:?} {capability:?}"
            );
        }
    }
}

#[test]
fn a_level_has_one_byte_and_no_other_byte_is_a_level() {
    for level in LEVELS {
        assert_eq!(AccessLevel::from_byte(level.to_byte()), Ok(level));
    }
    for byte in 5..=u8::MAX {
        assert!(AccessLevel::from_byte(byte).is_err(), "{byte}");
    }
}
