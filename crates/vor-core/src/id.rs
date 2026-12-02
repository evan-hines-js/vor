use borsh::{BorshDeserialize, BorshSerialize};

/// One MLS epoch of a vault's group.
#[derive(
    Clone, Copy, Eq, PartialEq, Ord, PartialOrd, Hash, Debug, BorshSerialize, BorshDeserialize,
)]
pub struct EpochId(u64);

impl EpochId {
    /// The epoch a vault's group starts at.
    pub const FIRST: Self = Self(0);
    #[must_use]
    pub const fn new(epoch: u64) -> Self {
        Self(epoch)
    }
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
    /// The epoch one commit after this one; `None` past the last.
    #[must_use]
    pub fn next(self) -> Option<Self> {
        self.0.checked_add(1).map(Self)
    }
    /// The epoch one commit before this one; `None` at the first.
    #[must_use]
    pub fn previous(self) -> Option<Self> {
        self.0.checked_sub(1).map(Self)
    }
}

/// A member's leaf in the vault's MLS tree.
#[derive(
    Clone, Copy, Eq, PartialEq, Ord, PartialOrd, Hash, Debug, BorshSerialize, BorshDeserialize,
)]
pub struct LeafIndex(u32);

impl LeafIndex {
    #[must_use]
    pub const fn new(leaf: u32) -> Self {
        Self(leaf)
    }
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }
}
