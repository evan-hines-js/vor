//! File transfer layered on the Vor KV store. A shared file is announced by a
//! KV value with `"type": "vor"` naming the sharing device, which signs it,
//! and the file's own key. The file is encrypted once, as fixed-size
//! records under that key, and every holder serves those same records over
//! Tor to every current member that proves its device identity, when that
//! member asks: the sharer, a member that helps share what it downloaded,
//! and the vault's mailbox, which reads none of them. The core never
//! interprets these payloads.
#![forbid(unsafe_code)]
pub mod agent;
pub mod backup;
pub mod cancel;
pub mod downloads;
mod held;
pub mod incoming;
pub mod objects;
pub mod payload;
pub mod progress;
pub mod record;
pub mod store;
#[cfg(feature = "test-utils")]
pub mod test_utils;
pub mod transfer;
mod writing;

/// The file layer's extension purpose: its local key, and the device
/// signatures over a shared file (`share\0`), the files a member holds
/// (`holdings\0`) and a download (`download\0`).
pub const PURPOSE: vor_keys::ExtensionPurpose = vor_keys::extension_purpose!("files.v1");
