//! Every invitation waits for the owner to compare and approve its join code.
use borsh::{BorshDeserialize, BorshSerialize};

/// The access the owner grants after verifying the joining device.
#[derive(Clone, Debug, Eq, PartialEq, BorshSerialize, BorshDeserialize)]
pub struct InvitationPolicy {
    pub access: crate::vault::MemberAccess,
}
