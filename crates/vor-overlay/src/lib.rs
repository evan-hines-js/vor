//! Transport-independent scheduling for eventual peer-to-peer reconciliation.
//! This crate never receives payloads, encryption keys or network addresses.
//! A host supplies authorized peers and exchanges through its vault adapter.
#![forbid(unsafe_code)]

mod selection;
pub use selection::{PeerSet, Traversal};

mod authority;
pub use authority::{AuthoritySet, MissingAuthority};

mod goal;
pub use goal::{Attempt, Exchange, Goal, Step, ATTEMPTS, PEERS};

pub mod driver;
