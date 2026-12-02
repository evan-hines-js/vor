//! Connection receipts retain the purpose and exact transcript they authenticate.
use super::{AuthenticatedPeer, ConnectionError};
use crate::GroupSession;
use borsh::{BorshDeserialize, BorshSerialize};
use sha2::{Digest, Sha256};
use std::marker::PhantomData;
use vor_core::prune::InventoryId;
use vor_ids::{
    sign,
    sign::{HashDomain, SignDomain, Statement},
    DeviceKey,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq, BorshSerialize, BorshDeserialize)]
pub enum ExchangeOutcome {
    /// Both exported snapshots were acknowledged after durable ingestion.
    Finished,
    /// The meeting carried membership only; reconnect at the new epoch.
    Retry,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, BorshSerialize, BorshDeserialize)]
pub enum EntryPresence {
    Missing,
    Present,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, BorshSerialize, BorshDeserialize)]
pub enum AcknowledgementPurpose {
    Progress,
    Completion,
    Availability,
    Inventory,
}
mod sealed {
    pub trait Digest {}
}
/// A digest constructed by the canonical builder for its acknowledgement purpose.
pub trait AcknowledgementDigest: sealed::Digest {
    const PURPOSE: AcknowledgementPurpose;
    fn as_bytes(&self) -> &[u8; 32];
}
macro_rules! digest {
    ($name:ident, $purpose:ident) => {
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        pub struct $name([u8; 32]);
        impl sealed::Digest for $name {}
        impl AcknowledgementDigest for $name {
            const PURPOSE: AcknowledgementPurpose = AcknowledgementPurpose::$purpose;
            fn as_bytes(&self) -> &[u8; 32] {
                &self.0
            }
        }
    };
}
digest!(ProgressDigest, Progress);
digest!(CompletionDigest, Completion);
digest!(AvailabilityDigest, Availability);
digest!(InventoryAgreementDigest, Inventory);

/// Canonical commitment to every item a device holds: kept, pruned and erased
/// revisions, prune records and key grants.
/// It is a claim until the authenticated receiver compares its own inventory.
#[derive(Clone, Copy, Debug, Eq, PartialEq, BorshSerialize, BorshDeserialize)]
pub struct InventorySummary([u8; 32]);
impl InventorySummary {
    #[must_use]
    pub fn of(items: &std::collections::BTreeSet<InventoryId>) -> Self {
        let mut hash = Sha256::new();
        hash.update(HashDomain::InventorySummary.frame(&[]));
        for item in items {
            hash.update(item.to_bytes());
        }
        Self(hash.finalize().into())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, BorshSerialize, BorshDeserialize)]
pub enum InventoryMatch {
    Different,
    Equal,
}

impl InventoryAgreementDigest {
    #[must_use]
    pub fn for_summary(summary: InventorySummary, matched: InventoryMatch) -> Self {
        Self(
            HashDomain::InventoryAgreement
                .digest(&[&summary.0, &vor_ids::encoding::borsh(&matched)]),
        )
    }
}

impl AvailabilityDigest {
    #[must_use]
    pub fn for_query(item: InventoryId, presence: EntryPresence) -> Self {
        let presence = vor_ids::encoding::borsh(&presence);
        Self(HashDomain::EntryAvailability.digest(&[&item.to_bytes(), &presence]))
    }
}

/// One ordered transfer transcript, shared by both transport directions.
#[derive(Clone)]
pub struct TransferTranscript(Sha256);
impl Default for TransferTranscript {
    fn default() -> Self {
        Self::new()
    }
}
impl TransferTranscript {
    #[must_use]
    pub fn new() -> Self {
        let mut hash = Sha256::new();
        hash.update(HashDomain::Transfer.frame(&[]));
        Self(hash)
    }
    /// Append one exact encoded frame and return the resulting durable-prefix
    /// claim.
    pub fn append(&mut self, frame: &[u8]) -> ProgressDigest {
        self.0
            .update(HashDomain::Transfer.frame(&[b"frame", frame]));
        self.progress()
    }
    /// The durable-prefix claim for everything appended so far.
    #[must_use]
    pub fn progress(&self) -> ProgressDigest {
        let mut hash = self.0.clone();
        hash.update(HashDomain::Transfer.frame(&[b"progress"]));
        ProgressDigest(hash.finalize().into())
    }
    #[must_use]
    pub fn finish(&self, outcome: ExchangeOutcome) -> CompletionDigest {
        let mut hash = self.0.clone();
        hash.update(HashDomain::Transfer.frame(&[b"outcome", &vor_ids::encoding::borsh(&outcome)]));
        CompletionDigest(hash.finalize().into())
    }
}

#[derive(Clone, Debug, BorshSerialize, BorshDeserialize)]
pub struct SignedConnectionAcknowledgement {
    body: AcknowledgementBody,
    signature: vor_ids::Signature,
}
#[derive(Clone, Debug, BorshSerialize, BorshDeserialize)]
struct AcknowledgementBody {
    context: [u8; 32],
    signer: DeviceKey,
    purpose: AcknowledgementPurpose,
    digest: [u8; 32],
}
impl AcknowledgementBody {
    fn statement(&self) -> Statement {
        Statement::new(
            SignDomain::ConnectionAck,
            &[
                &self.context,
                &self.signer.to_bytes(),
                &vor_ids::encoding::borsh(&self.purpose),
                &self.digest,
            ],
        )
    }
}
impl sign::Message for SignedConnectionAcknowledgement {
    fn statement(&self) -> Statement {
        self.body.statement()
    }
    fn signature(&self) -> &vor_ids::Signature {
        &self.signature
    }
}

/// Evidence bound to one connection, purpose, and expected transcript digest.
#[derive(Debug)]
pub struct ConnectionAcknowledgement<D> {
    signed: sign::Verified<SignedConnectionAcknowledgement>,
    purpose: PhantomData<fn() -> D>,
}
impl<D: AcknowledgementDigest> ConnectionAcknowledgement<D> {
    fn bind(
        signed: sign::Verified<&SignedConnectionAcknowledgement>,
        peer: &AuthenticatedPeer,
        expected: &D,
    ) -> Result<Self, ConnectionError> {
        if signed.body.digest != *expected.as_bytes() || signed.body.purpose != D::PURPOSE {
            return Err(ConnectionError::Unauthorized);
        }
        let proof = Self {
            signed: signed.into_owned(),
            purpose: PhantomData,
        };
        proof.require_peer(peer)?;
        Ok(proof)
    }
    ///
    /// # Errors
    /// Returns [`ConnectionError::Unauthorized`] if the receipt belongs to
    /// another connection or signer.
    pub fn require_peer(&self, peer: &AuthenticatedPeer) -> Result<(), ConnectionError> {
        if self.signed.body.context != peer.context || self.signed.body.signer != peer.device() {
            return Err(ConnectionError::Unauthorized);
        }
        Ok(())
    }
}
impl GroupSession {
    ///
    /// # Errors
    /// Returns [`ConnectionError::Unauthorized`] if the peer is not bound
    /// to this session or the identity cannot sign the acknowledgement.
    /// Also propagates failure to identify the local device.
    pub fn acknowledge_connection<D: AcknowledgementDigest>(
        &self,
        peer: &AuthenticatedPeer,
        digest: &D,
    ) -> Result<SignedConnectionAcknowledgement, ConnectionError> {
        self.bound_here(peer)?;
        let body = AcknowledgementBody {
            context: peer.context,
            signer: peer.local,
            purpose: D::PURPOSE,
            digest: *digest.as_bytes(),
        };
        let signature = sign::sign(&self.identity, &body.statement())
            .map_err(|_| ConnectionError::Unauthorized)?;
        Ok(SignedConnectionAcknowledgement { body, signature })
    }
    ///
    /// # Errors
    /// Returns [`ConnectionError::Unauthorized`] for a session, signer,
    /// signature, purpose, or transcript mismatch. Also propagates failure
    /// to identify the local device.
    pub fn verify_connection_acknowledgement<D: AcknowledgementDigest>(
        &self,
        peer: &AuthenticatedPeer,
        expected: &D,
        acknowledgement: &SignedConnectionAcknowledgement,
    ) -> Result<ConnectionAcknowledgement<D>, ConnectionError> {
        self.bound_here(peer)?;
        let verified = sign::Verified::try_from((acknowledgement, &peer.device()))
            .map_err(|_| ConnectionError::Unauthorized)?;
        ConnectionAcknowledgement::bind(verified, peer, expected)
    }
}
