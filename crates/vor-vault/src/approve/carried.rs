//! Offline history planning. Only encrypted evidence survives between reviews.
use super::{ApprovalPlan, Item, PruneReason};
use crate::{
    custody::Custody,
    history::{due, Decider, HistoryRules},
    store::vault::{Holds, Standing, StandingRow},
    VaultError,
};
use vor_core::{
    time::UnixSeconds,
    vault::{Ending, EntryContent, History, Pruned, PrunedVersion},
};
use vor_crypto::{approvals::AuthoritySigner, prune_evidence::PruneEvidence, Provider};

#[derive(Default, borsh::BorshSerialize, borsh::BorshDeserialize)]
struct Receipts(std::collections::BTreeMap<(vor_ids::GroupId, vor_core::vault::EntryId), Receipt>);

#[derive(borsh::BorshSerialize, borsh::BorshDeserialize)]
struct Receipt {
    snapshot: [u8; 32],
    since: u64,
}

impl crate::DeviceSetting for Receipts {
    const NAME: crate::SettingName = crate::SettingName::PruneObservations;
    type Error = VaultError;

    fn encode(&self) -> Vec<u8> {
        vor_ids::encoding::borsh(self)
    }

    fn decode(bytes: &[u8]) -> Result<Self, Self::Error> {
        let receipts: Self = borsh::from_slice(bytes).map_err(|_| VaultError::Invalid)?;
        receipts.check()?;
        Ok(receipts)
    }
}

impl Receipts {
    fn check(&self) -> Result<(), VaultError> {
        let mut counts = std::collections::BTreeMap::new();
        for ((group, _), receipt) in &self.0 {
            if UnixSeconds::new(receipt.since).is_none() {
                return Err(VaultError::Invalid);
            }
            let count = counts.entry(*group).or_insert(0_u64);
            *count += 1;
            if *count > crate::store::vault::MAX_PRUNE_ASKS {
                return Err(VaultError::Invalid);
            }
        }
        if counts.len() > usize::from(crate::home::MAX_SHARED_VAULTS) {
            return Err(VaultError::Invalid);
        }
        Ok(())
    }

    fn observe(&mut self, observed: &mut ObservedPrunes) -> Result<(), VaultError> {
        let evidence = &observed.evidence;
        let mut versions: Vec<_> = evidence
            .versions()
            .iter()
            .map(vor_core::vault::SealedVersion::revision)
            .collect();
        versions.sort_unstable();
        let mut prunes: Vec<_> = evidence
            .prunes()
            .iter()
            .map(vor_core::prune::PruneRecord::encode)
            .collect();
        prunes.sort_unstable();
        let snapshot = vor_ids::sign::HashDomain::PruneObservation.digest(&[
            &evidence.policy().encode_stored(),
            &evidence.request().encode(),
            &vor_ids::encoding::borsh(&versions),
            &vor_ids::encoding::borsh(&prunes),
        ]);
        let key = (observed.vault(), evidence.ask().entry());
        if let Some(receipt) = self.0.get(&key).filter(|r| r.snapshot == snapshot) {
            observed.since = UnixSeconds::new(receipt.since).ok_or(VaultError::Invalid)?;
        } else {
            self.0.insert(
                key,
                Receipt {
                    snapshot,
                    since: observed.since.as_secs(),
                },
            );
        }
        self.check()
    }
}

impl crate::home::Home {
    /// Retire local retention observations after an approved prune plan has
    /// entered the outgoing flow. A later request for that entry is observed anew.
    ///
    /// # Errors
    /// Rejects records outside this home's authority; propagates encrypted record
    /// decoding and durable publication failures.
    pub fn retire_prune_observations(
        &mut self,
        signed: &super::SignedPlan,
        provider: &Provider,
    ) -> Result<(), crate::location::LocationError> {
        if signed.prunes().is_empty() {
            return Ok(());
        }
        if signed
            .prunes()
            .iter()
            .any(|record| !self.governs(record.group(), record.authority()))
        {
            return Err(VaultError::Invalid.into());
        }
        let Some(mut receipts) = self.setting::<Receipts>()? else {
            return Ok(());
        };
        for record in signed.prunes() {
            receipts.0.remove(&(record.group(), record.entry()));
        }
        self.save_setting(&receipts, provider)
    }

    pub(crate) fn forget_prune_observations(
        &mut self,
        group: vor_ids::GroupId,
        provider: &Provider,
    ) -> Result<(), crate::location::LocationError> {
        let Some(mut receipts) = self.setting::<Receipts>()? else {
            return Ok(());
        };
        receipts.0.retain(|(vault, _), _| *vault != group);
        self.save_setting(&receipts, provider)
    }

    /// Retain the first local observation of this exact authenticated history.
    /// Reimporting after a restart preserves its age; changed evidence starts a
    /// new local clock. Peer data never supplies a receipt timestamp.
    ///
    /// # Errors
    /// Rejects a vault not governed here, malformed or excessive receipts, clock
    /// failure, or failure to durably publish the encrypted home record.
    pub fn observe_prunes(
        &mut self,
        evidence: PruneEvidence,
        provider: &Provider,
    ) -> Result<ObservedPrunes, crate::location::LocationError> {
        if !self.governs(
            evidence.policy().group(),
            evidence.policy().roster().authority(),
        ) {
            return Err(VaultError::Invalid.into());
        }
        let mut observed = ObservedPrunes::new(evidence, provider)?;
        let mut receipts = self.setting::<Receipts>()?.unwrap_or_default();
        receipts.observe(&mut observed)?;
        self.save_setting(&receipts, provider)?;
        Ok(observed)
    }
}

/// Authenticated carried history with its first observation on this computer.
/// The timestamp cannot be supplied by a peer. Re-observing starts retention
/// again; callers must retain this observation while a request awaits review.
pub struct ObservedPrunes {
    evidence: PruneEvidence,
    since: UnixSeconds,
}

impl ObservedPrunes {
    /// The authenticated policy under which this history was observed.
    #[must_use]
    pub fn policy(&self) -> &vor_crypto::policy_checkpoint::PolicyCheckpoint {
        self.evidence.policy()
    }

    pub(crate) fn vault(&self) -> vor_ids::GroupId {
        self.evidence.policy().group()
    }

    /// Start retention on the receiving computer, never at an author's save time.
    ///
    /// # Errors
    /// Propagates a failure to read the local clock.
    pub fn new(evidence: PruneEvidence, provider: &Provider) -> Result<Self, VaultError> {
        Ok(Self {
            evidence,
            since: provider.unix_seconds()?,
        })
    }

    /// Open under the authority, apply the shared history rules, and retain only
    /// the entry name and signed prune metadata in the reviewable plan. The caller
    /// must obtain the authority through fresh presence before invoking this.
    ///
    /// # Errors
    /// Rejects the wrong authority, unavailable custody keys, invalid encrypted
    /// history or a failed local clock. Nothing is signed by this operation.
    pub fn plan(
        &self,
        signer: &AuthoritySigner,
        custody: &Custody,
        provider: &Provider,
    ) -> Result<Option<ApprovalPlan>, VaultError> {
        let held = custody.open_prune_history(signer, &self.evidence)?;
        let Some(first) = held.first() else {
            return Err(VaultError::Invalid);
        };
        let pruned: Pruned = self
            .evidence
            .prunes()
            .iter()
            .flat_map(|record| {
                record
                    .pruned()
                    .iter()
                    .map(|(id, value)| (*id, value.clone()))
            })
            .collect();
        let history = History::of(first.name(), &held, &pruned);
        let rows: Vec<_> = history
            .versions()
            .iter()
            .map(|row| StandingRow {
                revision: row.version().revision(),
                standing: if row.current() {
                    Standing::Current
                } else {
                    Standing::Past
                },
                holds: Some(match row.version().version().content() {
                    EntryContent::Value(_) => Holds::Value,
                    EntryContent::Tombstone => Holds::Deletion,
                }),
                since: self.since,
            })
            .collect();
        let (versions, retention) = self.evidence.policy().history_rules();
        let eligible = due(
            HistoryRules {
                versions,
                retention,
            },
            &rows,
            provider.unix_seconds()?,
            Decider::Authority,
        );
        let versions: Vec<_> = self
            .evidence
            .ask()
            .due()
            .filter_map(|(revision, ending)| {
                let allowed = match ending {
                    Ending::Replaced => eligible.past.contains(&revision),
                    Ending::Closed => eligible.closing.contains(&revision),
                };
                allowed
                    .then(|| held.iter().find(|version| version.revision() == revision))
                    .flatten()
                    .map(|version| (revision, PrunedVersion::of(version.sealed(), ending)))
            })
            .collect();
        if versions.is_empty() {
            return Ok(None);
        }
        Ok(Some(ApprovalPlan {
            vault: self.evidence.policy().group(),
            authority: self.evidence.policy().roster().authority(),
            items: vec![Item::Prune {
                name: first.name().clone(),
                entry: self.evidence.ask().entry(),
                versions,
                reason: PruneReason::Rules,
            }],
            custody: custody.clone(),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DeviceSetting;
    use vor_core::version::WriteSequence;
    use vor_crypto::{approvals::SettingsChange, Retention, RetentionDays, VersionLimit};

    #[test]
    fn stored_receipts_preserve_age_only_for_the_same_evidence() {
        let clock = vor_test_fixtures::clock();
        let group = vor_ids::GroupId::from_bytes([0xCD; 32]);
        let members = vor_test_fixtures::create_n_member_group(group, 1, 723, &clock);
        let member = &members[0];
        let writer = member.entry_signer().unwrap();
        let name = vor_test_fixtures::clock::path("Bank");
        let version = vor_test_fixtures::clock::seal(
            vor_test_fixtures::clock::next(&writer, &name, [], None).unwrap(),
            EntryContent::Tombstone,
            UnixSeconds::new(1).unwrap(),
        )
        .unwrap();
        let evidence = |ending| {
            vor_test_fixtures::prune_evidence(
                member,
                &member.policy_checkpoint(),
                member
                    .as_committer()
                    .unwrap()
                    .ask_prunes(version.entry(), [(version.revision(), ending)])
                    .unwrap(),
                vec![version.sealed().clone()],
                Vec::new(),
            )
            .unwrap()
        };
        let mut original =
            ObservedPrunes::new(evidence(Ending::Closed), member.provider()).unwrap();
        let mut receipts = Receipts::default();
        receipts.observe(&mut original).unwrap();
        let encoded = receipts.encode();
        drop(receipts);
        assert!(clock.advance(std::time::Duration::from_hours(48)));
        let mut restored = Receipts::decode(&encoded).unwrap();
        let mut repeated =
            ObservedPrunes::new(evidence(Ending::Closed), member.provider()).unwrap();
        assert_ne!(original.since, repeated.since);
        restored.observe(&mut repeated).unwrap();
        assert_eq!(original.since, repeated.since);
        let mut changed =
            ObservedPrunes::new(evidence(Ending::Replaced), member.provider()).unwrap();
        restored.observe(&mut changed).unwrap();
        assert_ne!(original.since, changed.since);
        let mut trailing = encoded;
        trailing.push(0);
        assert!(Receipts::decode(&trailing).is_err());
    }

    #[test]
    fn carried_prunes_preserve_current_values_and_use_local_retention() {
        for limited in [false, true] {
            let clock = vor_test_fixtures::clock();
            let group = vor_ids::GroupId::from_bytes([0xCC; 32]);
            let mut members = vor_test_fixtures::create_n_member_group(group, 1, 722, &clock);
            let member = &mut members[0];
            let versions = if limited {
                VersionLimit::AtMost(std::num::NonZeroU16::MIN)
            } else {
                VersionLimit::Unlimited
            };
            for change in [
                SettingsChange::VersionLimit(versions),
                SettingsChange::Retention(Retention::Days(RetentionDays::new(1).unwrap())),
            ] {
                let approved = vor_test_fixtures::settings(member, change);
                member
                    .as_committer_mut()
                    .unwrap()
                    .change_settings(&approved)
                    .unwrap();
            }
            let writer = member.entry_signer().unwrap();
            let name = vor_test_fixtures::clock::path("Bank");
            let first = vor_test_fixtures::clock::seal(
                vor_test_fixtures::clock::next(&writer, &name, [], None).unwrap(),
                vor_test_fixtures::value(1),
                UnixSeconds::new(1).unwrap(),
            )
            .unwrap();
            let current = vor_test_fixtures::clock::seal(
                vor_test_fixtures::clock::next(&writer, &name, [&first], WriteSequence::new(1))
                    .unwrap(),
                vor_test_fixtures::value(2),
                UnixSeconds::new(2).unwrap(),
            )
            .unwrap();
            let evidence = |ending| {
                let request = member
                    .as_committer()
                    .unwrap()
                    .ask_prunes(
                        first.entry(),
                        [(first.revision(), ending), (current.revision(), ending)],
                    )
                    .unwrap();
                vor_test_fixtures::prune_evidence(
                    member,
                    &member.policy_checkpoint(),
                    request,
                    vec![current.sealed().clone(), first.sealed().clone()],
                    Vec::new(),
                )
                .unwrap()
            };
            let observed =
                ObservedPrunes::new(evidence(Ending::Replaced), member.provider()).unwrap();
            let wrong_ending =
                ObservedPrunes::new(evidence(Ending::Closed), member.provider()).unwrap();
            let authority = vor_test_fixtures::authority(group);
            let custody = Custody::default();
            assert_eq!(
                observed
                    .plan(&authority, &custody, member.provider())
                    .unwrap()
                    .is_some(),
                limited
            );
            assert!(clock.advance(std::time::Duration::from_hours(24)));
            let plan = observed
                .plan(&authority, &custody, member.provider())
                .unwrap()
                .unwrap();
            let [Item::Prune { versions, .. }] = plan.items() else {
                panic!("one prune")
            };
            assert_eq!(versions.len(), 1);
            assert_eq!(versions[0].0, first.revision());
            assert!(wrong_ending
                .plan(&authority, &custody, member.provider())
                .unwrap()
                .is_none());
            let fresh = ObservedPrunes::new(evidence(Ending::Replaced), member.provider()).unwrap();
            assert_eq!(
                fresh
                    .plan(&authority, &custody, member.provider())
                    .unwrap()
                    .is_some(),
                limited
            );
        }
    }
}
