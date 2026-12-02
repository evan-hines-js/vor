/// Opaque identity within one store. Its interpretation belongs to the adapter.
#[derive(
    Clone,
    Copy,
    Debug,
    Eq,
    PartialEq,
    Ord,
    PartialOrd,
    borsh::BorshSerialize,
    borsh::BorshDeserialize,
)]
pub struct ObjectId([u8; 32]);
impl ObjectId {
    #[must_use]
    pub const fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}
