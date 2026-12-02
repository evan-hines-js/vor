//! Checked membership, transport keys, permissions and governance for one
//! MLS epoch.
use crate::{
    device::TransportKeys,
    permissions::{Governance, Permission, Permissions},
    CryptoError,
};
use borsh::{BorshDeserialize, BorshSerialize};
use openmls::prelude::*;
use std::collections::{BTreeMap, BTreeSet};
use vor_core::{EpochId, LeafIndex};
use vor_ids::{AuthorityKey, DeviceKey, GroupId};

mod wire;

#[derive(Clone, Eq, PartialEq)]
pub struct Roster {
    group: GroupId,
    epoch: EpochId,
    members: BTreeMap<LeafIndex, Member>,
    governance: Governance,
}
#[derive(Clone, Eq, PartialEq)]
struct Member {
    device: DeviceKey,
    keys: TransportKeys,
    permission: Permission,
}

impl Roster {
    pub(crate) fn from_group(group: &MlsGroup, id: GroupId) -> Result<Self, CryptoError> {
        let extensions = group.extensions();
        if !extensions.required_capabilities().is_some_and(|required| {
            required
                .extension_types()
                .contains(&ExtensionType::Unknown(crate::permissions::EXTENSION_ID))
        }) {
            return Err(CryptoError::InvalidPermissions);
        }
        let permissions = &extensions
            .unknown(crate::permissions::EXTENSION_ID)
            .ok_or(CryptoError::InvalidPermissions)?
            .0;
        let members = group
            .members()
            .map(|member| {
                Ok((
                    LeafIndex::new(member.index.u32()),
                    DeviceKey::try_from(member.signature_key.as_slice())
                        .map_err(|_| CryptoError::InvalidDeviceIdentity)?,
                    crate::decode_credential(&member.credential)?,
                ))
            })
            .collect::<Result<Vec<_>, CryptoError>>()?;
        Self::checked(
            EpochId::new(group.epoch().as_u64()),
            members,
            permissions,
            id,
        )
    }
    fn checked(
        epoch: EpochId,
        members: Vec<(LeafIndex, DeviceKey, TransportKeys)>,
        encoded: &[u8],
        group: GroupId,
    ) -> Result<Self, CryptoError> {
        if members.is_empty() || members.len() > crate::MAX_MEMBERS {
            return Err(CryptoError::InvalidPermissions);
        }
        let mut permissions = Permissions::decode(encoded, group)?;
        let mut checked = BTreeMap::new();
        let mut devices = BTreeSet::new();
        for (leaf, device, keys) in members {
            let permission = permissions
                .members
                .remove(&device)
                .ok_or(CryptoError::InvalidPermissions)?;
            if permission.since() > epoch
                || !devices.insert(device)
                || checked
                    .insert(
                        leaf,
                        Member {
                            device,
                            keys,
                            permission,
                        },
                    )
                    .is_some()
            {
                return Err(CryptoError::InvalidPermissions);
            }
        }
        if !permissions.members.is_empty() {
            return Err(CryptoError::InvalidPermissions);
        }
        Ok(Self {
            group,
            epoch,
            members: checked,
            governance: permissions.governance,
        })
    }
    #[must_use]
    pub fn epoch(&self) -> EpochId {
        self.epoch
    }
    pub(crate) fn group(&self) -> GroupId {
        self.group
    }
    /// The vault's authority key, fixed when the vault started.
    #[must_use]
    pub fn authority(&self) -> AuthorityKey {
        self.governance.authority
    }
    /// The member the authority named the vault's committer: the one
    /// device that frames its commits.
    #[must_use]
    pub fn committer(&self) -> DeviceKey {
        self.governance.committer
    }
    /// The epoch the commit naming the current committer entered.
    #[must_use]
    pub fn committer_since(&self) -> EpochId {
        self.governance.committer_since
    }
    /// The epoch the commit setting the current settings entered.
    #[must_use]
    pub fn settings_since(&self) -> EpochId {
        self.governance.settings_since
    }
    /// The epoch the vault's latest removal entered: the epoch every
    /// admission approval made now names.
    #[must_use]
    pub fn removed_since(&self) -> EpochId {
        self.governance.removed_since
    }
    /// The epoch the commit admitting current member `device` entered: the
    /// stay a removal approval made now names.
    #[must_use]
    pub fn admitted(&self, device: DeviceKey) -> Option<EpochId> {
        self.permission(device).map(Permission::since)
    }
    pub(crate) fn governance(&self) -> Governance {
        self.governance
    }
    /// `device`'s permission in this roster.
    pub(crate) fn permission(&self, device: DeviceKey) -> Option<&Permission> {
        self.members
            .values()
            .find(|member| member.device == device)
            .map(|member| &member.permission)
    }
    #[must_use]
    pub fn members(&self) -> impl ExactSizeIterator<Item = (LeafIndex, DeviceKey)> + '_ {
        self.members
            .iter()
            .map(|(leaf, member)| (*leaf, member.device))
    }
    /// Every current member's device, in leaf order.
    #[must_use]
    pub fn devices(&self) -> impl ExactSizeIterator<Item = DeviceKey> + '_ {
        self.members.values().map(|member| member.device)
    }
    /// Every current member's device with the transport keys its
    /// credential carries.
    #[must_use]
    pub fn transport_keys(
        &self,
    ) -> impl ExactSizeIterator<Item = (DeviceKey, &TransportKeys)> + '_ {
        self.members
            .values()
            .map(|member| (member.device, &member.keys))
    }
    #[must_use]
    pub fn device(&self, leaf: LeafIndex) -> Option<DeviceKey> {
        self.members.get(&leaf).map(|member| member.device)
    }
    /// The member at `leaf`, with the transport keys its credential carries.
    pub(crate) fn member_at(&self, leaf: LeafIndex) -> Option<(DeviceKey, &TransportKeys)> {
        self.members
            .get(&leaf)
            .map(|member| (member.device, &member.keys))
    }
    #[must_use]
    pub fn leaf(&self, device: DeviceKey) -> Option<LeafIndex> {
        self.members()
            .find_map(|(leaf, member)| (member == device).then_some(leaf))
    }
    #[must_use]
    pub fn contains(&self, device: DeviceKey) -> bool {
        self.leaf(device).is_some()
    }
    /// Every member that reads, with the transport keys its credential
    /// carries, in device order: the devices the authority wraps the
    /// vault's data keys to.
    pub(crate) fn readers(&self) -> BTreeMap<DeviceKey, &TransportKeys> {
        self.members
            .values()
            .filter(|member| member.permission.level().reads())
            .map(|member| (member.device, &member.keys))
            .collect()
    }
    /// The commitment to this roster's readers.
    pub(crate) fn reader_set(&self) -> crate::approvals::ReaderSet {
        crate::approvals::ReaderSet::of(self.readers())
    }
    pub(crate) fn keys(&self, device: DeviceKey) -> Option<&TransportKeys> {
        self.members
            .values()
            .find(|member| member.device == device)
            .map(|member| &member.keys)
    }
    pub(crate) fn permissions(&self) -> Permissions {
        Permissions {
            members: self
                .members
                .values()
                .map(|member| (member.device, member.permission.clone()))
                .collect(),
            governance: self.governance,
        }
    }
    /// Every current member's device with the epoch its stay began.
    fn stays(&self) -> impl Iterator<Item = (DeviceKey, EpochId)> + '_ {
        self.members
            .values()
            .map(|member| (member.device, member.permission.since()))
    }
}

/// One stay a session saw end: `device` was a member from the commit
/// entering `from` until the commit entering `until` removed it.
#[derive(Clone, Copy, BorshSerialize, BorshDeserialize)]
struct Departure {
    device: DeviceKey,
    from: EpochId,
    until: EpochId,
}

/// What a session knows of the vault's membership before its current
/// roster: the first epoch it held, and every stay it saw end since, in the
/// order they ended. Each current member's stay began at its permission's
/// epoch, so these together give the members of every epoch the session
/// held, with one record per removal, however many epochs pass. A decoded
/// one is used only through [`PastMembership::checked`].
#[derive(Clone, BorshSerialize, BorshDeserialize)]
pub(crate) struct PastMembership {
    held_from: EpochId,
    departures: Vec<Departure>,
}

impl PastMembership {
    /// The record of a session whose first epoch is `held_from`.
    pub(crate) fn from_epoch(held_from: EpochId) -> Self {
        Self {
            held_from,
            departures: Vec::new(),
        }
    }

    /// The first epoch the session held.
    pub(crate) fn held_from(&self) -> EpochId {
        self.held_from
    }

    /// Every device whose stay ended at an epoch after `floor`.
    pub(crate) fn removed_after(&self, floor: EpochId) -> BTreeSet<DeviceKey> {
        self.departures
            .iter()
            .filter(|departure| departure.until > floor)
            .map(|departure| departure.device)
            .collect()
    }

    /// Record the stays the commit from `before` to `after` ended.
    pub(crate) fn record(&mut self, before: &Roster, after: &Roster) {
        if before.epoch >= after.epoch {
            return;
        }
        for (device, from) in before.stays() {
            if !after.contains(device) {
                self.departures.push(Departure {
                    device,
                    from,
                    until: after.epoch,
                });
            }
        }
    }

    /// This record, for a session whose roster is `current`: its first
    /// epoch is no later than the current one, and every stay in it ended
    /// within the epochs the session held, in order, after it began.
    pub(crate) fn checked(self, current: &Roster) -> Result<Self, CryptoError> {
        if self.held_from > current.epoch {
            return Err(CryptoError::InvalidPermissions);
        }
        let mut previous = self.held_from;
        for departure in &self.departures {
            if departure.until <= self.held_from
                || departure.until < previous
                || departure.until > current.epoch
                || departure.from >= departure.until
            {
                return Err(CryptoError::InvalidPermissions);
            }
            previous = departure.until;
        }
        Ok(self)
    }

    /// Whether `device` was a member at `epoch`, for a session whose roster
    /// is `current`. False for an epoch the session never held.
    pub(crate) fn was_member_at(
        &self,
        current: &Roster,
        device: DeviceKey,
        epoch: EpochId,
    ) -> bool {
        if epoch < self.held_from || epoch > current.epoch {
            return false;
        }
        current.admitted(device).is_some_and(|from| from <= epoch)
            || self.departures.iter().any(|departure| {
                departure.device == device && departure.from <= epoch && epoch < departure.until
            })
    }

    /// Whether `device` may have been a member at `epoch`, for a session
    /// whose roster is `current`: it was, at an epoch the session held, and
    /// at an earlier epoch, which only a relay vouches for, it may have
    /// been.
    pub(crate) fn may_have_held(
        &self,
        current: &Roster,
        device: DeviceKey,
        epoch: EpochId,
    ) -> bool {
        epoch < self.held_from || self.was_member_at(current, device, epoch)
    }

    /// Every device that was a member at some epoch from `start` up to the
    /// next commit that removed a device, among the epochs a session whose
    /// roster is `current` held. Empty for a `start` after the current
    /// epoch.
    pub(crate) fn generation_members(
        &self,
        current: &Roster,
        start: EpochId,
    ) -> BTreeSet<DeviceKey> {
        if current.epoch < start {
            return BTreeSet::new();
        }
        let low = start.max(self.held_from);
        let end = self
            .departures
            .iter()
            .map(|departure| departure.until)
            .filter(|until| *until > low)
            .min();
        let began_before_end = |from: EpochId| end.is_none_or(|end| from < end);
        current
            .stays()
            .filter(|(_, from)| began_before_end(*from))
            .map(|(device, _)| device)
            .chain(
                self.departures
                    .iter()
                    .filter(|departure| departure.until > low && began_before_end(departure.from))
                    .map(|departure| departure.device),
            )
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Policy validation must stand on its own when the authority is no
    /// longer an MLS member: even a refresh with no actions advances exactly
    /// one epoch. MLS framing is not the only place enforcing that rule.
    #[test]
    fn approval_policy_refuses_nonconsecutive_epochs() {
        let master = vor_test_fixtures::test_master_key();
        let group = GroupId::from_bytes([0x7A; 32]);
        let session = crate::GroupSession::create(
            crate::Identity::for_vault(master, group, crate::provider::seeded(718, "policy"))
                .unwrap(),
            master.authority_root(),
        )
        .unwrap();
        let mut before = session.roster().clone();
        before.epoch = EpochId::new(1);
        let policy = crate::approvals::ApprovalPolicy::new(group, &before);
        let mut after = before.clone();
        after.epoch = EpochId::new(2);
        assert!(policy.accepts(before.committer(), &after, &[]).is_ok());
        for epoch in [0, 1, 3, u64::MAX] {
            after.epoch = EpochId::new(epoch);
            assert!(matches!(
                policy.accepts(before.committer(), &after, &[]),
                Err(CryptoError::InvalidApproval)
            ));
        }
        before.epoch = EpochId::new(u64::MAX);
        after.epoch = EpochId::FIRST;
        assert!(matches!(
            crate::approvals::ApprovalPolicy::new(group, &before).accepts(
                before.committer(),
                &after,
                &[]
            ),
            Err(CryptoError::InvalidApproval)
        ));
    }
}
