//! What a current member sent that this device refused. The membership
//! view shows it
//! beside each member as the owner's reason to consider removing that
//! device. Removal stays the owner's decision: evidence alone removes no
//! one, so forged evidence cannot become a way to remove honest members.
use std::{collections::BTreeMap, num::NonZeroU64};

/// Locally observed protocol violations, refused where they arrived. These
/// identify invalid behavior, not a binary, malicious intent, or a remote
/// accusation that other members must trust. Transport failures do not count.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Refusal {
    /// An envelope at this device's epoch the member did not seal, or a
    /// payload that does not decode and verify.
    Forged,
    /// A membership commit or receipt, which only the owner's device sends.
    MembershipChange,
    /// A membership request in another device's name, or one asking to add
    /// a device, which joins only through its invitation.
    ForeignRequest,
    /// More concurrent versions of one key than one device may hold.
    PastCap,
}

impl Refusal {
    pub(crate) const ALL: [Self; 4] = [
        Self::Forged,
        Self::MembershipChange,
        Self::ForeignRequest,
        Self::PastCap,
    ];
}

/// Everything this device holds against one member.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Evidence {
    refusals: BTreeMap<Refusal, NonZeroU64>,
}

impl Evidence {
    pub(crate) fn new(refusals: BTreeMap<Refusal, NonZeroU64>) -> Self {
        Self { refusals }
    }

    /// How often this device refused `refusal` from the member.
    #[must_use]
    pub fn refused(&self, refusal: Refusal) -> Option<NonZeroU64> {
        self.refusals.get(&refusal).copied()
    }

    /// Every kind of refused traffic with its count.
    pub fn refusals(&self) -> impl Iterator<Item = (Refusal, NonZeroU64)> + '_ {
        self.refusals
            .iter()
            .map(|(refusal, count)| (*refusal, *count))
    }

    /// Nothing refused.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.refusals.is_empty()
    }
}
