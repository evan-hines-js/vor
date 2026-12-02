//! Identifiers and signatures every Vor crate names: vaults, device keys,
//! vault authority keys, Ed25519 signatures and onion addresses, each
//! validated once where it is decoded.
#![forbid(unsafe_code)]
pub mod authority;
pub mod device;
pub mod encoding;
pub mod group;
pub mod hex_id;
pub mod object;
pub mod onion;
pub mod point;
pub mod sign;
pub mod signature;
pub mod wiped;

pub use authority::{AuthorityKey, InvalidAuthorityKey};
pub use device::{BadSignature, DeviceKey, InvalidDeviceKey};
pub use group::{GroupId, IdLength};
pub use object::ObjectId;
pub use onion::{InvalidOnionAddress, OnionAddress};
pub use point::InvalidPoint;
pub use signature::{Signature, SignatureLength};
