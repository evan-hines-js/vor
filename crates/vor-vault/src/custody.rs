//! What a vault's authority keeps of its data keys: nothing secret. Every
//! key derives from the authority's root and the state its generation
//! started from (`vor_crypto::approvals::AuthoritySigner::extend`), so the
//! authority keeps only each generation it started: the chain of its keys,
//! the chain before it, and the removal that began it. From these it
//! rebuilds the keyring of any chain it started, as an admission's key
//! grant and a removal's next generation need.
use std::collections::BTreeMap;
use vor_core::keys::{KeyChain, Keyring};
use vor_crypto::approvals::AuthoritySigner;
use vor_ids::DeviceKey;

/// One generation the authority started: the removal of `device`'s stay
/// from `admitted`, after the keys `parent` commits to, giving the keys
/// `chain` commits to.
#[derive(Clone, Copy, Debug, Eq, PartialEq, borsh::BorshSerialize, borsh::BorshDeserialize)]
pub struct Start {
    pub chain: KeyChain,
    pub parent: KeyChain,
    pub device: DeviceKey,
    pub admitted: vor_core::EpochId,
}

use vor_crypto::approved::SignedApproval;

/// Every generation one vault's authority started, by the chain each
/// leaves.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Custody(BTreeMap<KeyChain, Start>);

impl Custody {
    #[must_use]
    pub fn of(starts: impl IntoIterator<Item = Start>) -> Self {
        Self(
            starts
                .into_iter()
                .map(|start| (start.chain, start))
                .collect(),
        )
    }

    /// Every generation recorded, in chain order.
    pub fn starts(&self) -> impl Iterator<Item = &Start> {
        self.0.values()
    }

    /// Note that the authority started `start`.
    pub fn record(&mut self, start: Start) {
        self.0.insert(start.chain, start);
    }

    /// Open policy-checked prune history with the authority's recorded key
    /// generations. The caller must obtain `signer` under fresh presence proof;
    /// this method neither creates nor retains an authority key. The keyring
    /// exists only during this call, and every entry uses the normal authenticated
    /// opening path, which also binds its displayed name to its signed entry ID.
    ///
    /// # Errors
    /// Rejects another authority or vault, unavailable custody, an unreadable
    /// version, or a sealed name that does not match its signed entry ID.
    /// Returns no partial history on failure.
    pub fn open_prune_history(
        &self,
        signer: &AuthoritySigner,
        evidence: &vor_crypto::prune_evidence::PruneEvidence,
    ) -> Result<Vec<vor_core::vault::EntryVersion>, crate::VaultError> {
        if signer.public() != evidence.policy().roster().authority()
            || signer.group() != evidence.policy().group()
        {
            return Err(crate::VaultError::Invalid);
        }
        let keyring = self.keyring(signer, evidence.policy().data_chain())?;
        evidence
            .versions()
            .iter()
            .cloned()
            .map(|sealed| vor_core::vault::EntryVersion::open(sealed, &keyring).map_err(Into::into))
            .collect()
    }

    /// The approval of `request` signed with `signer`, with the key grants
    /// it owes when `owed` names readers: an admission's grant of every
    /// generation up to the chain it names, or a reader's removal's grant
    /// of the generation it starts to every reader it leaves, which this
    /// custody records. The one signing of an approval, wherever the
    /// authority key is kept; the caller keeps the grants with the approval
    /// and carries them together.
    ///
    /// # Errors
    /// Rejects incompatible actions and owed keys, unknown key chains, or an
    /// invalid approval. Propagates key derivation, entropy, and grant signing errors.
    /// Custody remains unchanged on failure.
    pub fn sign(
        &mut self,
        signer: &AuthoritySigner,
        request: &vor_crypto::approvals::ApprovalRequest,
        owed: Option<vor_crypto::approvals::Owed>,
        provider: &vor_crypto::Provider,
    ) -> Result<SignedApproval, crate::VaultError> {
        use vor_crypto::approvals::Action;
        let Some(owed) = owed else {
            if let Action::Admit(admission) = request.action() {
                if vor_core::vault::AccessLevel::Member(admission.access).reads() {
                    return Err(crate::VaultError::Invalid);
                }
            }
            return Ok(SignedApproval {
                approval: signer.approve(request, None)?,
                grants: Vec::new(),
            });
        };
        let keyring = self.keyring(signer, owed.chain)?;
        let (keyring, next, start) = match request.action() {
            Action::Admit(_) => (keyring, None, None),
            Action::Remove { device, admitted } => {
                let (keyring, next) = signer.next_generation(keyring, &owed, (device, admitted))?;
                let start = Start {
                    chain: next.chain,
                    parent: owed.chain,
                    device,
                    admitted,
                };
                (keyring, Some(next), Some(start))
            }
            Action::Settings { .. } | Action::Committer { .. } => {
                return Err(crate::VaultError::Invalid);
            }
        };
        let mut grants = Vec::with_capacity(owed.readers.len());
        for (reader, transport) in &owed.readers {
            let entropy = vor_crypto::keys::GrantEntropy {
                ephemeral: zeroize::Zeroizing::new(provider.random_array()?),
                encapsulation: zeroize::Zeroizing::new(provider.random_array()?),
            };
            grants.push(vor_crypto::keys::KeyGrant::issue(
                signer,
                &keyring,
                (*reader, transport),
                &entropy,
            )?);
        }
        let approval = signer.approve(request, next)?;
        if let Some(start) = start {
            self.record(start);
        }
        Ok(SignedApproval { approval, grants })
    }

    /// The keyring whose keys `chain` commits to, rebuilt with `signer`
    /// from the vault's first key along the generations this authority
    /// started. Refused when it started none leading to `chain`.
    ///
    /// # Errors
    /// Returns `UnknownKeys` for a missing, cyclic, or inconsistent chain.
    /// Propagates key-generation extension errors.
    pub fn keyring(
        &self,
        signer: &AuthoritySigner,
        chain: KeyChain,
    ) -> Result<Keyring, crate::VaultError> {
        let first = signer.first_keyring();
        let mut path = Vec::new();
        let mut at = chain;
        while at != first.chain() {
            let start = self.0.get(&at).ok_or(crate::VaultError::UnknownKeys)?;
            if path.len() > self.0.len() {
                return Err(crate::VaultError::UnknownKeys);
            }
            path.push(*start);
            at = start.parent;
        }
        path.into_iter().rev().try_fold(first, |keyring, start| {
            let keyring = signer.extend(keyring, (start.device, start.admitted))?;
            if keyring.chain() == start.chain {
                Ok(keyring)
            } else {
                Err(crate::VaultError::UnknownKeys)
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn carried_prune_history_opens_only_with_its_authenticated_custody_chain() {
        use vor_core::{
            time::UnixSeconds,
            vault::{Ending, EntryContent, EntryVersion, NewVersion, Objects},
            version::{VersionClock, WriteSequence},
        };
        use vor_crypto::MembershipCommit;

        let group = vor_ids::GroupId::from_bytes([0xCA; 32]);
        let clock = vor_test_fixtures::clock();
        let mut members = vor_test_fixtures::create_n_member_group(group, 2, 721, &clock);
        let signer = vor_test_fixtures::authority(group);
        let mut checkpoint = members[0].policy_checkpoint();
        let removed = members[1].device_id().unwrap();
        let mut custody = Custody::default();
        let removal = vor_crypto::approvals::ApprovalRequest::new(
            group,
            members[0].removal_of(removed).unwrap(),
        );
        let approved = custody
            .sign(
                &signer,
                &removal,
                members[0].remaining_after(removed).unwrap(),
                members[0].provider(),
            )
            .unwrap();
        let encoded = members[0]
            .as_committer_mut()
            .unwrap()
            .remove_member(&approved.approval)
            .unwrap();
        checkpoint
            .advance([MembershipCommit::decode(&encoded)])
            .unwrap();
        let keys = custody.keyring(&signer, checkpoint.data_chain()).unwrap();
        let name = vor_test_fixtures::clock::path("Bank");
        let writer = members[0].entry_signer().unwrap();
        let draft =
            VersionClock::next(&writer, keys.entry_id(&name), [], WriteSequence::new(0)).unwrap();
        let version = EntryVersion::new(
            draft,
            NewVersion {
                name: &name,
                content: EntryContent::Tombstone,
                saved: UnixSeconds::new(100).unwrap(),
                objects: Objects::none(),
            },
            &keys,
            [7; 32],
        )
        .unwrap();
        let request = members[0]
            .as_committer()
            .unwrap()
            .ask_prunes(version.entry(), [(version.revision(), Ending::Replaced)])
            .unwrap();
        assert!(matches!(
            EntryVersion::open(version.sealed().clone(), &signer.first_keyring()),
            Err(vor_core::vault::VaultError::MissingKey)
        ));
        let evidence = vor_test_fixtures::prune_evidence(
            &members[0],
            &checkpoint,
            request,
            vec![version.sealed().clone()],
            Vec::new(),
        )
        .unwrap();
        assert!(matches!(
            Custody::default().open_prune_history(&signer, &evidence),
            Err(crate::VaultError::UnknownKeys)
        ));
        let foreign = vor_test_fixtures::authority(vor_ids::GroupId::from_bytes([0xCB; 32]));
        assert!(custody.open_prune_history(&foreign, &evidence).is_err());
        let opened = custody.open_prune_history(&signer, &evidence).unwrap();
        assert_eq!(opened.len(), 1);
        assert_eq!(opened[0].name(), &name);
        assert_eq!(opened[0].revision(), version.revision());
    }

    #[test]
    fn refused_approval_does_not_record_a_generation() {
        use vor_crypto::approvals::{Action, ApprovalRequest, Owed};

        let group = vor_ids::GroupId::from_bytes([0xC8; 32]);
        let signer = vor_test_fixtures::authority(group);
        let mut custody = Custody::default();
        let before = custody.clone();
        let request = ApprovalRequest::new(
            vor_ids::GroupId::from_bytes([0xC9; 32]),
            Action::Remove {
                device: vor_test_fixtures::clock::fixture_device(1),
                admitted: vor_core::EpochId::FIRST,
            },
        );
        let owed = Owed {
            chain: signer.first_keyring().chain(),
            readers: BTreeMap::new(),
        };
        assert!(custody
            .sign(
                &signer,
                &request,
                Some(owed.clone()),
                &vor_crypto::Provider::default()
            )
            .is_err());
        assert_eq!(custody, before);

        let retry = ApprovalRequest::new(group, request.action());
        let result = custody
            .sign(
                &signer,
                &retry,
                Some(owed),
                &vor_crypto::Provider::default(),
            )
            .unwrap();
        result.approval.verify(group, signer.public()).unwrap();
        let starts: Vec<_> = custody.starts().collect();
        assert_eq!(starts.len(), 1);
        assert!(custody.keyring(&signer, starts[0].chain).is_ok());
    }

    /// Two removals approved from one state start unrelated keys: a
    /// removal approved and never committed grants its readers a key no
    /// later generation uses, so a reader removed later from that same
    /// state holds no key to anything after its removal. The custody
    /// rebuilds exactly the keyring each start leads to.
    #[test]
    fn a_stale_removal_grant_never_names_a_later_generation() {
        let group = vor_ids::GroupId::from_bytes([0xC7; 32]);
        let signer = vor_test_fixtures::authority(group);
        let first = signer.first_keyring();
        let chain = first.chain();
        let (a, c) = (
            vor_test_fixtures::clock::fixture_device(1),
            vor_test_fixtures::clock::fixture_device(2),
        );
        let since = vor_core::EpochId::new(3);
        let after_a = signer.extend(signer.first_keyring(), (a, since)).unwrap();
        let after_c = signer.extend(signer.first_keyring(), (c, since)).unwrap();
        assert_ne!(after_a.chain(), after_c.chain());
        let key = |keyring: &Keyring| {
            keyring
                .key(vor_core::keys::Generation::new(1))
                .unwrap()
                .as_bytes()
                .to_vec()
        };
        assert_ne!(key(&after_a), key(&after_c));
        let mut custody = Custody::default();
        for (device, keyring) in [(a, &after_a), (c, &after_c)] {
            custody.record(Start {
                chain: keyring.chain(),
                parent: chain,
                device,
                admitted: since,
            });
        }
        let rebuilt = custody.keyring(&signer, after_c.chain()).unwrap();
        assert_eq!(key(&rebuilt), key(&after_c));
        assert!(matches!(
            custody.keyring(&signer, vor_core::keys::KeyChain::from_bytes([1; 32])),
            Err(crate::VaultError::UnknownKeys)
        ));
    }
}
