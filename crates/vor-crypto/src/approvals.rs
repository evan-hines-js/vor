//! The vault's authority key and its approvals. The authority approves
//! actions, never MLS commits: the committer builds each commit later, with
//! its own entropy, and carries in it the approval of exactly each action
//! the commit performs. Every device checks a received commit in one
//! function, [`ApprovalPolicy::accepts`]: the current committer framed it,
//! or the device a committer approval in it names, and each action the
//! commit performs, read from the roster it leaves and the roster it makes,
//! carries an approval of exactly that action and nothing else does. Key
//! refreshes change no membership and need no approval.
//!
//! An approval binds the vault and its action, so it applies nowhere else.
//! Each action applies at most once, because each approval names the epoch
//! whose state it applies to, which every member reads from the roster
//! alone: an admission names the epoch of the vault's latest removal, so
//! the removal of the device it admitted, or any other, leaves it stale; a
//! removal names the epoch its device's stay began, so it ends that stay
//! and no later one; and a settings or committer approval names the epoch
//! whose state it replaces, so a later change leaves it stale.
//!
//! The approval of a change of who reads carries the keys it owes, so the
//! vault's data keys never wait for the authority's device to see the
//! commit. An admission names the chain of the vault's data keys
//! (`vor_core::keys::KeyChain`) its key grant carries. The approval of a
//! reader's removal names the next generation's chain and the readers it
//! leaves, and its key grants wrap that generation to exactly them; the
//! generation's key derives from the state the approval was made from, so
//! an approval that goes stale grants a key that seals nothing. A commit
//! that starts a generation performs exactly one action.
#![deny(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::as_conversions
)]
use crate::roster::Roster;
use crate::CryptoError;
use borsh::{BorshDeserialize, BorshSerialize};
use vor_core::{
    keys::{GenerationStart, KeyChain, Keyring},
    prune::PruneRecord,
    vault::{EntryId, MemberAccess},
    version::WriterGrant,
    EpochId,
};
use vor_ids::sign::{self, SignDomain, Statement};
use vor_ids::{AuthorityKey, DeviceKey, GroupId, Signature};

/// The largest encoded approval.
pub const MAX_APPROVAL_BYTES: usize = 640;

/// The most approvals one commit carries: an admission or a removal per
/// member, a settings change and a committer change.
pub const MAX_COMMIT_APPROVALS: usize = 2 * crate::MAX_MEMBERS + 2;

/// A change of one of the vault's settings.
#[derive(Clone, Copy, Debug, Eq, PartialEq, BorshSerialize, BorshDeserialize)]
pub enum SettingsChange {
    /// How many versions of each entry the vault keeps.
    VersionLimit(crate::VersionLimit),
    /// How long a superseded onion route stays hosted.
    OnionRetention(crate::OnionRetention),
    /// How long the vault keeps earlier versions and deleted entries.
    Retention(crate::Retention),
}

/// The admission of one joining device, as the authority approves it: the
/// access request it answers, the join code the person compared, the
/// device the request's key package names, its level, `replaces`, the
/// epoch the vault's latest removal entered when the request was verified,
/// and `keys`, the chain of the vault's data keys then, which the
/// admission's key grant carries. The admission applies only while that
/// removal is still the latest and that chain the current one.
#[derive(Clone, Copy, Debug, Eq, PartialEq, BorshSerialize, BorshDeserialize)]
pub struct Admission {
    pub request: crate::pairing::AccessRequestId,
    pub join_code: [u8; 32],
    pub device: DeviceKey,
    pub access: MemberAccess,
    pub replaces: EpochId,
    pub keys: KeyChain,
}

impl Admission {
    /// The admission of `request` at `access`, in the vault as `request`
    /// was verified against it.
    #[must_use]
    pub fn of(request: &crate::pairing::VerifiedAccessRequest, access: MemberAccess) -> Self {
        Self {
            request: request.id(),
            join_code: *request.join_code().as_bytes(),
            device: request.device(),
            access,
            replaces: request.removed_since(),
            keys: request.keys(),
        }
    }
}

/// The commitment to the readers a roster holds, each device with the
/// transport keys its credential carries: what a removal's approval names
/// as the readers its key grants go to.
#[derive(Clone, Copy, Debug, Eq, PartialEq, BorshSerialize, BorshDeserialize)]
pub struct ReaderSet([u8; 32]);

impl ReaderSet {
    /// The set of `readers`, in device order.
    #[must_use]
    pub fn of(
        readers: std::collections::BTreeMap<DeviceKey, &crate::device::TransportKeys>,
    ) -> Self {
        let parts: Vec<Vec<u8>> = readers
            .into_iter()
            .flat_map(|(device, keys)| [device.as_bytes().to_vec(), keys.credential()])
            .collect();
        let parts: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
        Self(vor_ids::sign::HashDomain::ReaderSet.digest(&parts))
    }
}

/// What the approval of a reader's removal adds to its action: the chain
/// of the generation the removal starts and the readers it leaves, the
/// devices its key grants wrap that generation to.
#[derive(Clone, Copy, Debug, Eq, PartialEq, BorshSerialize, BorshDeserialize)]
pub struct NextGeneration {
    pub chain: KeyChain,
    pub readers: ReaderSet,
}

/// The readers a removal leaves, as the committer asks for it: the chain
/// of the vault's data keys before it, and each remaining reader's device
/// with its credential, for the authority to wrap the next generation to.
#[derive(Clone, BorshSerialize, BorshDeserialize)]
struct Remaining {
    chain: KeyChain,
    readers: Vec<(DeviceKey, Vec<u8>)>,
}

/// One action the authority approves.
#[derive(Clone, Copy, Debug, Eq, PartialEq, BorshSerialize, BorshDeserialize)]
pub enum Action {
    Admit(Admission),
    /// Remove `device` from the stay the commit entering epoch `admitted`
    /// began.
    Remove {
        device: DeviceKey,
        admitted: EpochId,
    },
    /// A settings change replacing the settings set at epoch `replaces`.
    Settings {
        change: SettingsChange,
        replaces: EpochId,
    },
    /// Name `device` the vault's committer, replacing the committer named
    /// at epoch `replaces`.
    Committer {
        device: DeviceKey,
        replaces: EpochId,
    },
}

/// What the committer asks the authority to approve: one action in one
/// vault. It travels as its encoding, which carries no secret.
#[derive(Clone, Copy, Debug, Eq, PartialEq, BorshSerialize, BorshDeserialize)]
pub struct ApprovalRequest {
    group: GroupId,
    action: Action,
}

impl ApprovalRequest {
    #[must_use]
    pub fn new(group: GroupId, action: Action) -> Self {
        Self { group, action }
    }

    #[must_use]
    pub fn group(&self) -> GroupId {
        self.group
    }

    #[must_use]
    pub fn action(&self) -> Action {
        self.action
    }

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        vor_ids::encoding::borsh(self)
    }

    /// Decode a bounded record.
    ///
    /// # Errors
    /// Returns `InvalidApproval` if the record exceeds its size limit or is
    /// malformed, including trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() > MAX_APPROVAL_BYTES {
            return Err(CryptoError::InvalidApproval);
        }
        borsh::from_slice(bytes).map_err(|_| CryptoError::InvalidApproval)
    }

    /// What the authority signs approving this request, with the next
    /// generation a reader's removal starts.
    fn statement(&self, next: Option<&NextGeneration>) -> Statement {
        Statement::new(
            SignDomain::Approval,
            &[
                self.group.as_bytes(),
                &vor_ids::encoding::borsh(&self.action),
                &vor_ids::encoding::borsh(&next),
            ],
        )
    }
}

/// The largest encoded approval request record: an admission's carries the
/// joining device's whole signed access request, and a reader's removal
/// every remaining reader's credential.
pub const MAX_APPROVAL_REQUEST_BYTES: usize = crate::pairing::MAX_KEY_PACKAGE_BYTES
    + 4096
    + crate::MAX_MEMBERS * (32 + 4 + crate::device::CREDENTIAL_BYTES);

/// What the authority's person judges a request by: for an admission, the
/// committer's contact identity from the invitation and the joining
/// device's exact signed access request, from which the join code derives;
/// for a removal, the queued request it settles: who asked to remove whom,
/// and for a reader's removal the readers it leaves.
#[derive(Clone, BorshSerialize, BorshDeserialize)]
enum Grounds {
    Join {
        contact: crate::device::ContactIdentity,
        request: Box<crate::pairing::SignedAccessRequest>,
    },
    Removal {
        removal: crate::membership::Removal,
        remaining: Option<Remaining>,
    },
}

/// The committer's signed request that the authority approve one admission
/// or removal, carried through the vault to whichever device holds the
/// authority key. An admission's carries the committer's contact identity
/// from the invitation, and no key to the invitation's address. Signed only by
/// [`crate::Committer::ask_admission`] and [`crate::Committer::ask_removal`];
/// checked by [`crate::GroupSession::verify_approval_request`].
#[derive(Clone, BorshSerialize, BorshDeserialize)]
pub struct SignedApprovalRequest {
    request: ApprovalRequest,
    grounds: Grounds,
    signature: Signature,
}

impl std::fmt::Debug for SignedApprovalRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignedApprovalRequest")
            .field("request", &self.request)
            .finish_non_exhaustive()
    }
}

/// What the committer signs for `request` on `grounds`.
fn grounds_statement(request: &ApprovalRequest, grounds: &Grounds) -> Statement {
    Statement::new(
        SignDomain::ApprovalRequest,
        &[
            request.group.as_bytes(),
            &vor_ids::encoding::borsh(&request.action),
            &vor_ids::encoding::borsh(grounds),
        ],
    )
}

impl sign::Message for SignedApprovalRequest {
    fn statement(&self) -> Statement {
        grounds_statement(&self.request, &self.grounds)
    }
    fn signature(&self) -> &Signature {
        &self.signature
    }
}

impl SignedApprovalRequest {
    /// The action it asks the authority to approve, in its vault.
    #[must_use]
    pub fn request(&self) -> &ApprovalRequest {
        &self.request
    }

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        vor_ids::encoding::borsh(self)
    }

    /// Decode a bounded record.
    ///
    /// # Errors
    /// Returns `InvalidApproval` if the record exceeds its size limit or is
    /// malformed, including trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() > MAX_APPROVAL_REQUEST_BYTES {
            return Err(CryptoError::InvalidApproval);
        }
        borsh::from_slice(bytes).map_err(|_| CryptoError::InvalidApproval)
    }

    /// The devices approving this request wraps the vault's data keys to,
    /// with the chain of keys each is given: for a join, the joining device
    /// at the chain the admission names; for a reader's removal, every
    /// reader it leaves, from the chain before it. `None` for a removal of
    /// a device that reads nothing. The authority checks nothing here that
    /// the commit does not: a wrong reader or chain makes the approval one
    /// no commit carries (`ApprovalPolicy::accepts`).
    ///
    /// # Errors
    /// Returns `InvalidApproval` when the action and grounds disagree, or
    /// propagates access-request authentication and credential decoding errors.
    pub fn owed(&self, provider: &crate::Provider) -> Result<Option<Owed>, CryptoError> {
        match (&self.request.action, &self.grounds) {
            (Action::Admit(admission), Grounds::Join { .. })
                if !vor_core::vault::AccessLevel::Member(admission.access).reads() =>
            {
                Ok(None)
            }
            (Action::Admit(admission), Grounds::Join { request, .. }) => {
                let (package, _) = request.authenticate(provider)?;
                let keys = crate::decode_credential(package.leaf_node().credential())?;
                Ok(Some(Owed {
                    chain: admission.keys,
                    readers: [(admission.device, keys)].into(),
                }))
            }
            (Action::Remove { .. }, Grounds::Removal { remaining, .. }) => remaining
                .as_ref()
                .map(|remaining| {
                    Ok(Owed {
                        chain: remaining.chain,
                        readers: remaining
                            .readers
                            .iter()
                            .map(|(device, credential)| {
                                crate::device::TransportKeys::from_credential(credential)
                                    .map(|keys| (*device, keys))
                            })
                            .collect::<Result<_, _>>()?,
                    })
                })
                .transpose(),
            _ => Err(CryptoError::InvalidApproval),
        }
    }
}

/// The readers an approval wraps the vault's data keys to, and the chain of
/// keys before it.
#[derive(Clone)]
pub struct Owed {
    pub chain: KeyChain,
    pub readers: std::collections::BTreeMap<DeviceKey, crate::device::TransportKeys>,
}

/// What a verified approval request asks, as the authority's person sees
/// it before approving.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Asked {
    /// Let a device in: the admission to approve, with the join code the
    /// authority's device derived itself from the request's grounds.
    Join {
        admission: Admission,
        code: crate::pairing::JoinCode,
    },
    /// Remove `device` from the stay that began at epoch `admitted`, as
    /// queued removal `id` asks.
    Removal {
        id: crate::membership::RemovalId,
        device: DeviceKey,
        admitted: EpochId,
    },
}

impl Asked {
    /// The action approving this request approves.
    #[must_use]
    pub fn action(&self) -> Action {
        match *self {
            Self::Join { admission, .. } => Action::Admit(admission),
            Self::Removal {
                device, admitted, ..
            } => Action::Remove { device, admitted },
        }
    }
}

impl crate::GroupSession {
    /// An approval request checked against this vault and its current
    /// committer ([`SignedApprovalRequest::verify`]).
    ///
    /// # Errors
    /// Propagates [`SignedApprovalRequest::verify`] failures for this vault
    /// and its current committer.
    pub fn verify_approval_request(
        &self,
        signed: &SignedApprovalRequest,
    ) -> Result<Asked, CryptoError> {
        signed.verify(self.group_id(), self.committer(), self.provider())
    }
}

impl SignedApprovalRequest {
    /// The one check of an approval request: `committer` signed it for
    /// vault `group`, an admission's request, device and join code are
    /// exactly those its grounds give, and a removal's device is the target
    /// of the queued removal its grounds cite, whose id the request names
    /// from who asked and whom. The join code is derived here from
    /// the committer's contact and the signed access request, as the joining
    /// device derives it. A member checks it against the committer its
    /// roster names; a home keeping the vault's authority key on a computer
    /// outside the vault, against the committer it named before it left.
    ///
    /// # Errors
    /// Returns `InvalidApproval` for a wrong vault, invalid committer
    /// signature, or grounds that do not match the action. Propagates
    /// contact-identity and access-request authentication errors.
    pub fn verify(
        &self,
        group: GroupId,
        committer: DeviceKey,
        provider: &crate::Provider,
    ) -> Result<Asked, CryptoError> {
        if self.request.group != group {
            return Err(CryptoError::InvalidApproval);
        }
        sign::Verified::try_from((self, &committer)).map_err(|_| CryptoError::InvalidApproval)?;
        match (self.request.action, &self.grounds) {
            (Action::Admit(admission), Grounds::Join { contact, request }) => {
                if contact.device()? != committer || request.group() != group {
                    return Err(CryptoError::InvalidApproval);
                }
                let (_, authenticated) = request.authenticate(provider)?;
                let code = crate::pairing::JoinCode::derive(contact, request);
                if request.id() != admission.request
                    || authenticated.signer() != admission.device
                    || code.as_bytes() != &admission.join_code
                {
                    return Err(CryptoError::InvalidApproval);
                }
                Ok(Asked::Join { admission, code })
            }
            (Action::Remove { device, admitted }, Grounds::Removal { removal, .. }) => {
                if removal.target() != device {
                    return Err(CryptoError::InvalidApproval);
                }
                Ok(Asked::Removal {
                    id: removal.id(),
                    device,
                    admitted,
                })
            }
            _ => Err(CryptoError::InvalidApproval),
        }
    }
}

impl crate::GroupSession {
    /// The readers the removal of `target` leaves, with the chain of the
    /// vault's data keys now: what its approval wraps the next generation
    /// to. `None` when `target` reads nothing, so its removal starts no
    /// generation.
    ///
    /// # Errors
    /// Returns an error if `target` is not a member of this vault.
    pub fn remaining_after(&self, target: DeviceKey) -> Result<Option<Owed>, CryptoError> {
        if !self.member_level(target)?.reads() {
            return Ok(None);
        }
        Ok(Some(Owed {
            chain: self.data_chain(),
            readers: self
                .readers()
                .into_iter()
                .filter(|(device, _)| *device != target)
                .collect(),
        }))
    }
}

impl<S: std::borrow::Borrow<crate::GroupSession>> crate::Committer<S> {
    /// The committer's request that the authority admit `request`, verified
    /// against `invitation`, at `access`.
    ///
    /// # Errors
    /// Returns `InvalidAccessRequest` if the request names another invitation,
    /// or `InvalidApproval` if signing the approval request fails.
    pub fn ask_admission(
        &self,
        request: &crate::pairing::VerifiedAccessRequest,
        invitation: &crate::pairing::Invitation,
        access: MemberAccess,
    ) -> Result<SignedApprovalRequest, CryptoError> {
        if request.invitation() != invitation.id() {
            return Err(CryptoError::InvalidAccessRequest);
        }
        self.ask(
            Action::Admit(Admission::of(request, access)),
            Grounds::Join {
                contact: invitation.committer().identity(),
                request: Box::new(request.request().message().clone()),
            },
        )
    }

    /// The committer's request that the authority approve queued `removal`
    /// of its target's current stay, with the readers it leaves when its
    /// target reads.
    ///
    /// # Errors
    /// Returns an error if the target is not a current member, or
    /// `InvalidApproval` if signing the approval request fails.
    pub fn ask_removal(
        &self,
        removal: &crate::membership::Removal,
    ) -> Result<SignedApprovalRequest, CryptoError> {
        let session = self.session();
        let remaining = session
            .remaining_after(removal.target())?
            .map(|owed| Remaining {
                chain: owed.chain,
                readers: owed
                    .readers
                    .iter()
                    .map(|(device, keys)| (*device, keys.credential()))
                    .collect(),
            });
        self.ask(
            session.removal_of(removal.target())?,
            Grounds::Removal {
                removal: *removal,
                remaining,
            },
        )
    }

    fn ask(&self, action: Action, grounds: Grounds) -> Result<SignedApprovalRequest, CryptoError> {
        let session = self.session();
        let request = ApprovalRequest::new(session.group_id(), action);
        let signature = sign::sign(&session.identity, &grounds_statement(&request, &grounds))
            .map_err(|_| CryptoError::InvalidApproval)?;
        Ok(SignedApprovalRequest {
            request,
            grounds,
            signature,
        })
    }
}

/// The authority's signature over one action in one vault. An admission's
/// approval also carries the admitted device's writer grant, and a reader's
/// removal the next generation it starts. Signed only by
/// [`AuthoritySigner::approve`]; decoded from any source, and checked
/// against the vault's authority key by [`Approval::verify`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, BorshSerialize)]
pub struct Approval {
    request: ApprovalRequest,
    signature: Signature,
    grant: Option<Signature>,
    next: Option<NextGeneration>,
}

impl BorshDeserialize for Approval {
    fn deserialize_reader<R: std::io::Read>(reader: &mut R) -> std::io::Result<Self> {
        let request = ApprovalRequest::deserialize_reader(reader)?;
        let signature = Signature::deserialize_reader(reader)?;
        let grant = Option::<Signature>::deserialize_reader(reader)?;
        let next = Option::<NextGeneration>::deserialize_reader(reader)?;
        if grant.is_some() != matches!(request.action, Action::Admit(_))
            || (next.is_some() && !matches!(request.action, Action::Remove { .. }))
        {
            return Err(std::io::ErrorKind::InvalidData.into());
        }
        Ok(Self {
            request,
            signature,
            grant,
            next,
        })
    }
}

impl Approval {
    #[must_use]
    pub fn request(&self) -> &ApprovalRequest {
        &self.request
    }

    #[must_use]
    pub fn action(&self) -> Action {
        self.request.action
    }

    #[must_use]
    pub fn group(&self) -> GroupId {
        self.request.group
    }

    /// The generation a reader's removal starts, as this approval names it.
    #[must_use]
    pub fn next(&self) -> Option<NextGeneration> {
        self.next
    }

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        vor_ids::encoding::borsh(self)
    }

    /// Decode a bounded record.
    ///
    /// # Errors
    /// Returns `InvalidApproval` if the record exceeds its size limit or is
    /// malformed, including trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() > MAX_APPROVAL_BYTES {
            return Err(CryptoError::InvalidApproval);
        }
        borsh::from_slice(bytes).map_err(|_| CryptoError::InvalidApproval)
    }

    /// The one check of an approval: vault `group`'s authority key `authority`
    /// signed it for that vault, and an admission's grant names the admitted
    /// device under the same key.
    ///
    /// # Errors
    /// Returns `InvalidApproval` for another vault, an invalid authority
    /// signature, or a missing or invalid admission writer grant.
    pub fn verify(&self, group: GroupId, authority: AuthorityKey) -> Result<(), CryptoError> {
        if self.request.group != group {
            return Err(CryptoError::InvalidApproval);
        }
        authority
            .verify(&self.request.statement(self.next.as_ref()), &self.signature)
            .map_err(|_| CryptoError::InvalidApproval)?;
        self.writer_grant(authority).map(|_| ())
    }

    /// The writer grant an admission's approval carries, checked under
    /// `authority`; `None` for every other action.
    pub(crate) fn writer_grant(
        &self,
        authority: AuthorityKey,
    ) -> Result<Option<WriterGrant>, CryptoError> {
        match (self.request.action, self.grant) {
            (Action::Admit(admission), Some(grant)) => {
                WriterGrant::from_signature(self.request.group, authority, admission.device, grant)
                    .map(Some)
                    .map_err(|_| CryptoError::InvalidApproval)
            }
            (Action::Admit(_), None) => Err(CryptoError::InvalidApproval),
            (_, _) => Ok(None),
        }
    }
}

/// One vault's authority key, derived on the home that holds the root as
/// `HKDF(root, "vor.vault.authority.v1", vault)` and held in memory only,
/// with the root of the vault's data keys. It signs approvals, writer
/// grants, key grants and prune records, and nothing else.
pub struct AuthoritySigner {
    key: ed25519_dalek::SigningKey,
    public: AuthorityKey,
    group: GroupId,
    data: vor_keys::DataKeys,
}

impl std::fmt::Debug for AuthoritySigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthoritySigner")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

impl AuthoritySigner {
    /// Vault `group`'s authority key under `root`.
    #[must_use]
    pub fn derive(root: vor_keys::AuthorityRoot<'_>, group: GroupId) -> Self {
        let seed = root.seed(group);
        let key = ed25519_dalek::SigningKey::from_bytes(&seed);
        let public = AuthorityKey::from(&key);
        Self {
            key,
            public,
            group,
            data: root.data_keys(group),
        }
    }

    /// The vault's keyring as it starts: its first generation alone.
    #[must_use]
    pub fn first_keyring(&self) -> Keyring {
        Keyring::first(
            self.group,
            self.data.key(GenerationStart::first(self.group).as_bytes()),
        )
    }

    /// `keyring` with the next generation's key: the one the removal of
    /// `device`'s stay from `admitted` starts after `keyring`'s chain.
    ///
    /// # Errors
    /// Returns `InvalidApproval` if the keyring belongs to another vault or
    /// has exhausted the representable generations.
    pub fn extend(
        &self,
        keyring: Keyring,
        (device, admitted): (DeviceKey, EpochId),
    ) -> Result<Keyring, CryptoError> {
        if keyring.group() != self.group {
            return Err(CryptoError::InvalidApproval);
        }
        let start = GenerationStart::after(self.group, keyring.chain(), device, admitted);
        keyring
            .with_next(self.data.key(start.as_bytes()))
            .map_err(|_| CryptoError::InvalidApproval)
    }

    /// `keyring`, at `owed`'s chain, with the generation the removal of
    /// `device`'s stay from `admitted` starts added, and what the removal's
    /// approval names of it: that generation's chain and the readers
    /// `owed` leaves. The key derives from the chain and the removal, so
    /// one approved from another state derives another key.
    ///
    /// # Errors
    /// Returns `InvalidApproval` if the keyring does not match `owed`'s chain,
    /// belongs to another vault, or has exhausted the representable generations.
    pub fn next_generation(
        &self,
        keyring: Keyring,
        owed: &Owed,
        (device, admitted): (DeviceKey, EpochId),
    ) -> Result<(Keyring, NextGeneration), CryptoError> {
        if keyring.chain() != owed.chain {
            return Err(CryptoError::InvalidApproval);
        }
        let keyring = self.extend(keyring, (device, admitted))?;
        let next = NextGeneration {
            chain: keyring.chain(),
            readers: ReaderSet::of(owed.readers.iter().map(|(d, k)| (*d, k)).collect()),
        };
        Ok((keyring, next))
    }

    #[must_use]
    pub fn public(&self) -> AuthorityKey {
        self.public
    }

    /// The vault this key approves for.
    #[must_use]
    pub fn group(&self) -> GroupId {
        self.group
    }

    /// The one signing of an approval: `request`'s action in this key's
    /// vault, with an admitted device's writer grant, and for a reader's
    /// removal the generation `next` it starts.
    ///
    /// # Errors
    /// Returns `InvalidApproval` for another vault, a next generation on an
    /// action other than removal, or an approval-signing failure. Propagates
    /// `InvalidPermissions` if issuing an admission's writer grant fails.
    pub fn approve(
        &self,
        request: &ApprovalRequest,
        next: Option<NextGeneration>,
    ) -> Result<Approval, CryptoError> {
        if request.group != self.group
            || (next.is_some() && !matches!(request.action, Action::Remove { .. }))
        {
            return Err(CryptoError::InvalidApproval);
        }
        let signature = sign::sign(&self.key, &request.statement(next.as_ref()))
            .map_err(|_| CryptoError::InvalidApproval)?;
        let grant = match request.action {
            Action::Admit(admission) => Some(self.grant(admission.device)?.signature()),
            Action::Remove { .. } | Action::Settings { .. } | Action::Committer { .. } => None,
        };
        Ok(Approval {
            request: *request,
            signature,
            grant,
            next,
        })
    }

    /// `writer`'s grant as a signer of this vault's versions.
    pub(crate) fn grant(&self, writer: DeviceKey) -> Result<WriterGrant, CryptoError> {
        let signature = sign::sign(
            &self.key,
            &WriterGrant::statement(self.group, self.public, writer),
        )
        .map_err(|_| CryptoError::InvalidPermissions)?;
        WriterGrant::from_signature(self.group, self.public, writer, signature)
            .map_err(|_| CryptoError::InvalidPermissions)
    }

    /// The records pruning `pruned` of `entry` from this vault's history,
    /// each revision with what it leaves behind: the authority's approval
    /// of that prune.
    ///
    /// # Errors
    /// Returns `InvalidPermissions` if signing a prune record fails.
    pub fn sign_prune(
        &self,
        entry: EntryId,
        pruned: Vec<(vor_core::vault::RevisionId, vor_core::vault::PrunedVersion)>,
    ) -> Result<Vec<PruneRecord>, CryptoError> {
        PruneRecord::sign_pruned(self.group, self.public, &self.key, entry, pruned)
            .map_err(|_| CryptoError::InvalidPermissions)
    }

    /// `statement` signed by this vault's authority key: the one signer of
    /// the authority's key grants (`crate::keys`).
    pub(crate) fn sign_statement(
        &self,
        statement: &vor_ids::sign::Statement,
    ) -> Result<Signature, CryptoError> {
        sign::sign(&self.key, statement).map_err(|_| CryptoError::InvalidPermissions)
    }
}

/// What one vault requires of each commit leaving the roster `before`.
pub struct ApprovalPolicy<'a> {
    group: GroupId,
    before: &'a Roster,
}

/// One action a commit performs, read from the two rosters around it.
#[derive(Clone, Copy)]
enum Performed {
    Admit {
        device: DeviceKey,
        access: MemberAccess,
        grant: Signature,
    },
    /// A removal, with the generation it starts when its device read: the
    /// chain and the readers the roster after it holds.
    Remove {
        device: DeviceKey,
        admitted: EpochId,
        starts: Option<NextGeneration>,
    },
    Settings {
        settings: crate::permissions::Settings,
    },
    Committer {
        device: DeviceKey,
    },
}

impl<'a> ApprovalPolicy<'a> {
    pub(crate) fn new(group: GroupId, before: &'a Roster) -> Self {
        Self { group, before }
    }

    /// Whether `sender` may frame a commit carrying `approvals`: the current
    /// committer, or the device an authentic committer approval among them
    /// names in place of it. Checked before anything is merged.
    pub(crate) fn admits_sender(
        &self,
        sender: DeviceKey,
        approvals: &[Approval],
    ) -> Result<(), CryptoError> {
        if sender == self.before.committer() {
            return Ok(());
        }
        let governance = self.before.governance();
        let named = approvals.iter().any(|approval| {
            approval.action()
                == Action::Committer {
                    device: sender,
                    replaces: governance.committer_since,
                }
                && approval.verify(self.group, governance.authority).is_ok()
        });
        if named {
            Ok(())
        } else {
            Err(CryptoError::NotCommitter)
        }
    }

    /// The one check of a commit, received or this device's own: `sender`
    /// may frame it, the vault's authority key stays, and every action from
    /// the roster before to `after` carries exactly its approval among
    /// `approvals`, each of them authentic. A commit naming a committer is
    /// framed by the device it names, so the commit that names it is its
    /// first; every other commit is framed by the committer it leaves.
    ///
    /// # Errors
    /// Returns `NotCommitter` for an unauthorized sender, `InvalidTransportKeys`
    /// if a retained member's keys change, or `InvalidApproval` when approvals
    /// do not exactly authorize the roster and governance changes. Propagates
    /// errors from validating the data generation after a reader's removal.
    pub fn accepts(
        &self,
        sender: DeviceKey,
        after: &Roster,
        approvals: &[Approval],
    ) -> Result<(), CryptoError> {
        if self.before.group() != self.group
            || after.group() != self.group
            || self.before.epoch().next() != Some(after.epoch())
        {
            return Err(CryptoError::InvalidApproval);
        }
        self.admits_sender(sender, approvals)?;
        let before = self.before.governance();
        let now = after.governance();
        if now.authority != before.authority {
            return Err(CryptoError::InvalidApproval);
        }
        for approval in approvals {
            approval.verify(self.group, before.authority)?;
        }
        let mut performed = self.performed(after)?;
        let starts = performed.iter().any(|action| {
            matches!(
                action,
                Performed::Remove {
                    starts: Some(_),
                    ..
                }
            )
        });
        if starts && (performed.len() != 1 || approvals.len() != 1) {
            return Err(CryptoError::InvalidApproval);
        }
        for approval in approvals {
            let Some(at) = performed
                .iter()
                .position(|action| approves(approval, *action, before))
            else {
                return Err(CryptoError::InvalidApproval);
            };
            performed.swap_remove(at);
        }
        if !performed.is_empty() {
            return Err(CryptoError::InvalidApproval);
        }
        let names =
            now.committer != before.committer || now.committer_since != before.committer_since;
        let framer = if names {
            now.committer
        } else {
            before.committer
        };
        if sender != framer {
            return Err(CryptoError::NotCommitter);
        }
        Ok(())
    }

    /// Every action the commit from the roster before to `after` performs.
    /// A member the commit keeps keeps its level and every transport key
    /// its credential carries, the committer's own path leaf included: the
    /// roster is the only source of a peer's keys, and no approval changes
    /// them.
    fn performed(&self, after: &Roster) -> Result<Vec<Performed>, CryptoError> {
        let before = self.before;
        let entered = after.epoch();
        let mut performed = Vec::new();
        let (was, now) = (before.governance(), after.governance());
        let next = NextGeneration {
            chain: now.data.chain,
            readers: after.reader_set(),
        };
        for (device, permission) in before.permissions().members {
            match after.permission(device) {
                None => performed.push(Performed::Remove {
                    device,
                    admitted: permission.since(),
                    starts: permission.level().reads().then_some(next),
                }),
                Some(kept) if *kept != permission => return Err(CryptoError::InvalidApproval),
                Some(_) if after.keys(device) != before.keys(device) => {
                    return Err(CryptoError::InvalidTransportKeys)
                }
                Some(_) => {}
            }
        }
        for (device, permission) in after.permissions().members {
            if before.contains(device) {
                continue;
            }
            let vor_core::vault::AccessLevel::Member(access) = permission.level() else {
                return Err(CryptoError::InvalidApproval);
            };
            if permission.since() != entered {
                return Err(CryptoError::InvalidApproval);
            }
            performed.push(Performed::Admit {
                device,
                access,
                grant: permission.grant().signature(),
            });
        }
        let removes_a_reader =
            before.permissions().members.values().any(|permission| {
                permission.level().reads() && !after.contains(permission.device())
            });
        let data = if removes_a_reader {
            was.data.after_removal(entered, now.data.chain)?
        } else {
            was.data
        };
        if now.data != data {
            return Err(CryptoError::InvalidApproval);
        }
        let removes = before.devices().any(|device| !after.contains(device));
        let removed_since = if removes { entered } else { was.removed_since };
        if now.removed_since != removed_since {
            return Err(CryptoError::InvalidApproval);
        }
        if now.settings_since != was.settings_since || now.settings != was.settings {
            if now.settings_since != entered {
                return Err(CryptoError::InvalidApproval);
            }
            performed.push(Performed::Settings {
                settings: now.settings,
            });
        }
        if now.committer_since != was.committer_since || now.committer != was.committer {
            if now.committer_since != entered {
                return Err(CryptoError::InvalidApproval);
            }
            performed.push(Performed::Committer {
                device: now.committer,
            });
        }
        Ok(performed)
    }
}

/// Whether `approval` approves exactly `performed`, for a vault whose
/// governance before the commit was `before`.
fn approves(
    approval: &Approval,
    performed: Performed,
    before: crate::permissions::Governance,
) -> bool {
    match (performed, approval.action()) {
        (
            Performed::Admit {
                device,
                access,
                grant,
            },
            Action::Admit(admission),
        ) => {
            admission.device == device
                && admission.access == access
                && admission.replaces == before.removed_since
                && admission.keys == before.data.chain
                && approval.grant == Some(grant)
        }
        (
            Performed::Remove {
                device,
                admitted,
                starts,
            },
            Action::Remove {
                device: approved,
                admitted: stay,
            },
        ) => device == approved && admitted == stay && starts == approval.next,
        (Performed::Settings { settings }, Action::Settings { change, replaces }) => {
            replaces == before.settings_since && before.settings.with(change) == settings
        }
        (
            Performed::Committer { device },
            Action::Committer {
                device: named,
                replaces,
            },
        ) => replaces == before.committer_since && device == named,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A removal request's grounds cite the queued removal it settles: the
    /// request names that removal's id, and one whose action removes another
    /// device than the removal it cites asks for nothing.
    #[test]
    fn removal_grounds_cite_the_removal_of_the_device_asked_for() {
        let master = vor_test_fixtures::test_master_key();
        let group = GroupId::from_bytes([0xD4; 32]);
        let owner = crate::GroupSession::create(
            crate::Identity::for_vault(master, group, crate::provider::seeded(9111, "owner"))
                .unwrap(),
            master.authority_root(),
        )
        .unwrap();
        let committer = owner.as_committer().unwrap();
        let requester = owner.device_id().unwrap();
        let removal = |removal| Grounds::Removal {
            removal,
            remaining: None,
        };
        let (target, other) = (
            vor_test_fixtures::clock::fixture_device(3),
            vor_test_fixtures::clock::fixture_device(4),
        );
        let action = Action::Remove {
            device: target,
            admitted: EpochId::FIRST,
        };
        let queued = crate::membership::Removal::new(requester, target);
        let honest = committer.ask(action, removal(queued)).unwrap();
        assert!(matches!(
            owner.verify_approval_request(&honest),
            Ok(Asked::Removal { id, device, .. }) if id == queued.id() && device == target
        ));
        let elsewhere = crate::membership::Removal::new(requester, other);
        let forged = committer.ask(action, removal(elsewhere)).unwrap();

        assert!(matches!(
            owner.verify_approval_request(&forged),
            Err(CryptoError::InvalidApproval)
        ));
    }
}
