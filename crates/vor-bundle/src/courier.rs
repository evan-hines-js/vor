//! The port every carrier of bundles implements. A carrier packs a
//! bundle's bytes into what it carries (a stream in memory, a file on a
//! drive, a sequence of QR codes) as the bundle is sealed, and unpacks what
//! arrived back into a stream of bundle bytes. It never reads what a bundle
//! holds: [`crate::receive`] does, the same way whichever carrier brought
//! it.
use crate::{
    stream::{BundleStream, Sealed},
    wire::BundleError,
};

pub trait Courier {
    /// What this carrier moves.
    type Parcel;
    /// Why it could not.
    type Error: From<BundleError>;
    /// # Errors
    /// Returns a carrier error if packing the sealed bundle fails.
    fn pack(&self, bundle: Sealed) -> Result<Self::Parcel, Self::Error>;
    /// # Errors
    /// Returns a carrier error if the parcel cannot provide a bundle stream.
    fn unpack(&self, parcel: Self::Parcel) -> Result<BundleStream, Self::Error>;
}

/// A bundle on one computer: its bytes, read in memory by the home that
/// applies it as the home that made it seals them, record by record.
pub struct InMemory;

impl Courier for InMemory {
    type Parcel = BundleStream;
    type Error = BundleError;

    fn pack(&self, bundle: Sealed) -> Result<BundleStream, BundleError> {
        Ok(bundle.into_stream())
    }

    fn unpack(&self, parcel: BundleStream) -> Result<BundleStream, BundleError> {
        Ok(parcel)
    }
}
