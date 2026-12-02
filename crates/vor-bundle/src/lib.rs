//! Bundles: the one interface between homes, and between the roles of one
//! home ([`docs/handoff/ROLES.md`]).
//!
//! A bundle is a typed JSON document signed by its sender home's bundle
//! key and sealed to its receiver's bundle key with a fresh X25519 and
//! ML-KEM-768 agreement (`vor_crypto::kem`). The seal binds both homes'
//! keys and the bundle's id, which the receiver applies at most once. Two
//! homes first exchange their keys with a [`Received::Offer`] and a
//! [`Body::PairingAccept`], each screen showing the same [`PairingCode`].
//! Between paired homes, a [`Body::ApprovalRequest`] carries a committer's
//! request to the computer keeping the vault's authority key, and a
//! [`Body::SignedPlan`] carries the approval back.
//!
//! [`receive`] is the one way in: it decodes a bundle's bounded head once,
//! opens it, checks its signature, that it names this home, and that its
//! sender may send it. An entry copy's attachments follow as streams of
//! fixed-size records, each opened and checked as it is read, so no file
//! is ever held whole ([`AttachmentStream`]). It runs nothing it receives;
//! attachments stay opaque bytes. The same seal, decode and checks run on
//! one computer, where a bundle passes in memory ([`InMemory`]), and
//! between two, where it travels as a file on a drive or an animated QR
//! sequence ([`QrSequence`]). Every carrier is an adapter of [`Courier`];
//! this crate does no I/O of its own: a bundle is read from and written to
//! the readers its caller hands it.
#![forbid(unsafe_code)]
mod courier;
mod keys;
mod pairing;
mod prune_request;
mod qr;
mod stream;
mod wire;

pub use courier::{Courier, InMemory};
pub use keys::{BundleKey, BundleKeyId, HomeKeys, InvalidBundleKey, BUNDLE_KEY_BYTES};
pub use pairing::{ComputerName, Pairing, PairingCode, PairingError, Pairings, MAX_PAIRINGS};
pub use prune_request::PruneRequest;
pub use qr::{QrSequence, MAX_QR_BUNDLE_BYTES, MAX_QR_FRAMES};
pub use stream::{AttachmentStream, BundleStream, Sealed};
pub use wire::{
    offer, receive, sign, Attachment, Body, BundleError, BundleId, EntryCopy, Offer, Opened,
    Received, Signed, FLOOR_BUNDLE_BYTES, MAX_ATTACHMENTS, MAX_DOCUMENT_BYTES,
};
