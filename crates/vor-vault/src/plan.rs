//! What a device hosts and how it dials each member, derived from durable
//! vault state and its clock. Planning persists expired route retirements, so a restart
//! resumes the right set. Addresses belong to address generations: one
//! starts at every commit that removes a device, and a commit that only adds
//! devices or refreshes keys keeps it. Every member address is discoverable
//! only by the members it serves: a member hosts its address in the current
//! generation from the moment it applies the removal, discoverable by the
//! other current members, a joiner among them from the moment the add is
//! applied, and the earlier address each current member last reached
//! it at, discoverable only by the current members of that generation. The owner also hosts, for each lagging member,
//! the previous addresses that member can still compute, discoverable only
//! by the lagging members themselves, and one independent address per
//! answerable invitation.
use crate::authority::Role;
use crate::{Vault, VaultAccess, VaultError};
use std::collections::{BTreeMap, BTreeSet};
use vor_core::EpochId;
use vor_crypto::{
    addresses::{AddressGeneration, GenerationId},
    device::{Contact, DeviceSecrets},
    onion::{Discovery, DiscoveryKey, DiscoverySecret, HostedKey},
    pairing::InvitationId,
};
use vor_ids::DeviceKey;
use vor_ids::OnionAddress;

/// Which of this device's services a stream arrived on: its address in one
/// address generation, or an invitation's.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum Served {
    Generation(GenerationId),
    Invitation(InvitationId),
}

/// One address this device hosts for one address generation.
#[derive(Debug)]
pub struct EpochService {
    generation: GenerationId,
    secret: HostedKey,
    discovery: Discovery,
}

/// One address the owner hosts for one answerable invitation.
#[derive(Debug)]
pub struct InvitationService {
    invitation: InvitationId,
    secret: HostedKey,
    expires_at: vor_core::UnixSeconds,
}

/// How this device moves from its previous address to its current one.
#[derive(Debug)]
pub enum Switch {
    /// Only the current address: every current member that met this device
    /// met it there.
    Settled,
    /// Earlier addresses answer beside the current one until every member
    /// met this device in a later generation.
    Overlap { previous: Previous },
}

/// The earlier addresses a moving device keeps answering at, oldest first,
/// each for the current members who belonged to its generation.
#[derive(Debug)]
pub struct Previous(Vec<EpochService>);

/// What a device hosts. Built only by `VaultAccess::service_plan`.
/// Its role, roster, keys and generations cannot be recombined externally.
/// ```compile_fail
/// fn replace_roster(plan: &mut vor_vault::plan::ServicePlan) {
///     plan.0 = todo!();
/// }
/// ```
/// A member holds
/// its current service and its switch; a joining device has no plan.
#[derive(Debug)]
pub struct ServicePlan(Plan, Option<vor_core::UnixSeconds>);

#[derive(Debug)]
enum Plan {
    Member {
        current: EpochService,
        switch: Switch,
        members: BTreeSet<DiscoveryKey>,
    },
    Committer {
        current: EpochService,
        switch: Switch,
        /// Epochs strictly below the current one that lagging members hold,
        /// other than the switch's, ascending.
        previous: Vec<EpochService>,
        invitations: Vec<InvitationService>,
        members: BTreeSet<DiscoveryKey>,
    },
}

/// One service of a plan, as a host launches it. Its label, key and discovery
/// policy come from the same validated plan.
/// ```compile_fail
/// fn relabel(plan: &mut vor_vault::plan::Planned<'_>, label: vor_vault::plan::PlannedService) {
///     plan.service = label;
/// }
/// ```
#[derive(Clone, Copy, Debug)]
pub struct Planned<'a> {
    service: PlannedService,
    secret: &'a HostedKey,
    /// Who may discover the service; a change applies in place.
    discovery: &'a Discovery,
}

impl<'a> Planned<'a> {
    #[must_use]
    pub fn service(&self) -> PlannedService {
        self.service
    }
    #[must_use]
    pub fn secret(&self) -> &'a HostedKey {
        self.secret
    }
    #[must_use]
    pub fn discovery(&self) -> &'a Discovery {
        self.discovery
    }
}

/// What one planned service is for.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PlannedService {
    /// The current generation's address, carrying vault sync and file
    /// downloads.
    Current(GenerationId),
    /// An earlier generation's address, carrying vault sync only.
    Earlier(GenerationId),
    /// An invitation's address, carrying vault sync only.
    Invitation(InvitationId),
}

impl PlannedService {
    /// The service a stream arriving here is served on.
    #[must_use]
    pub fn served(self) -> Served {
        match self {
            Self::Current(generation) | Self::Earlier(generation) => Served::Generation(generation),
            Self::Invitation(invitation) => Served::Invitation(invitation),
        }
    }
}

static OPEN: Discovery = Discovery::Open;

impl EpochService {
    /// The generation this address belongs to.
    #[must_use]
    pub fn generation(&self) -> GenerationId {
        self.generation
    }
    #[must_use]
    pub fn address(&self) -> OnionAddress {
        self.secret.address()
    }
    #[must_use]
    pub fn discovery(&self) -> &Discovery {
        &self.discovery
    }

    fn planned(&self, current: bool) -> Planned<'_> {
        Planned {
            service: if current {
                PlannedService::Current(self.generation)
            } else {
                PlannedService::Earlier(self.generation)
            },
            secret: &self.secret,
            discovery: &self.discovery,
        }
    }
}

impl InvitationService {
    #[must_use]
    pub fn invitation(&self) -> InvitationId {
        self.invitation
    }
    #[must_use]
    pub fn address(&self) -> OnionAddress {
        self.secret.address()
    }
    /// When the invitation stops being answerable, used or not.
    #[must_use]
    pub fn expires_at(&self) -> vor_core::UnixSeconds {
        self.expires_at
    }
}

impl Switch {
    /// The earlier addresses while they still answer.
    #[must_use]
    pub fn previous(&self) -> &[EpochService] {
        match self {
            Self::Settled => &[],
            Self::Overlap { previous, .. } => &previous.0,
        }
    }
}

impl ServicePlan {
    /// The committer's extra catch-up addresses; absent on a member plan.
    #[must_use]
    pub fn catch_up(&self) -> Option<&[EpochService]> {
        match &self.0 {
            Plan::Member { .. } => None,
            Plan::Committer { previous, .. } => Some(previous),
        }
    }

    /// This device's address at the current epoch, hosted or waiting.
    #[must_use]
    pub fn current(&self) -> &EpochService {
        match &self.0 {
            Plan::Member { current, .. } | Plan::Committer { current, .. } => current,
        }
    }

    #[must_use]
    pub fn switch(&self) -> &Switch {
        match &self.0 {
            Plan::Member { switch, .. } | Plan::Committer { switch, .. } => switch,
        }
    }

    /// Whether no other device is a current member.
    #[must_use]
    pub fn is_alone(&self) -> bool {
        self.members().is_empty()
    }

    /// The discovery keys of every current member other than this device.
    #[must_use]
    pub fn members(&self) -> &BTreeSet<DiscoveryKey> {
        match &self.0 {
            Plan::Member { members, .. } | Plan::Committer { members, .. } => members,
        }
    }

    /// Every service to host now: the current one, the previous ones while
    /// they answer, then the owner's catch-up and invitation services. A
    /// device alone in its vault hosts no current address: no member could
    /// discover it.
    #[must_use]
    pub fn services(&self) -> Vec<Planned<'_>> {
        let switch = self.switch();
        let mut services = Vec::new();
        if !self.is_alone() {
            services.push(self.current().planned(true));
        }
        services.extend(
            switch
                .previous()
                .iter()
                .map(|service| service.planned(false)),
        );
        if let Plan::Committer {
            previous,
            invitations,
            ..
        } = &self.0
        {
            services.extend(previous.iter().map(|service| service.planned(false)));
            services.extend(invitations.iter().map(|service| Planned {
                service: PlannedService::Invitation(service.invitation),
                secret: &service.secret,
                discovery: &OPEN,
            }));
        }
        services
    }

    /// The earliest moment this plan changes on its own: an invitation
    /// stops being answerable or a superseded route reaches its deadline.
    #[must_use]
    pub fn next_change(&self) -> Option<vor_core::UnixSeconds> {
        let invitation = match &self.0 {
            Plan::Member { .. } => None,
            Plan::Committer { invitations, .. } => {
                invitations.iter().map(|service| service.expires_at).min()
            }
        };
        invitation.into_iter().chain(self.1).min()
    }
}

impl Vault {
    /// The epochs a lagging member at `floor` may hold: `floor` and
    /// `floor + 1`, newest first, never past the current epoch.
    fn lagging_epochs(floor: EpochId, current: EpochId) -> impl Iterator<Item = EpochId> {
        [floor.next(), Some(floor)]
            .into_iter()
            .flatten()
            .filter(move |epoch| *epoch <= current)
    }

    /// The address generation in effect at `epoch`, the one central mapping
    /// from epochs to addresses: the current generation from its first epoch
    /// on, and before that the generation the committer retained the epoch
    /// with.
    fn generation_at(&self, epoch: EpochId) -> Result<AddressGeneration, VaultError> {
        Ok(self.store.generation_at(epoch)?)
    }

    fn own_service(
        &self,
        generation: &AddressGeneration,
        discovery: Discovery,
    ) -> Result<EpochService, VaultError> {
        Ok(EpochService {
            generation: generation.id(),
            secret: self.session.own_service_in(&self.secrets, generation)?,
            discovery,
        })
    }

    /// How to dial current member `device` in this device's current address
    /// generation.
    pub(crate) fn contact_in_current(
        &self,
        device: DeviceKey,
    ) -> Result<Option<Contact>, VaultError> {
        Ok(self
            .session
            .contact_in(device, &self.store.current_generation()?)?)
    }

    /// The switch: beside the current address, the earlier address each
    /// current member last reached this device at answers the current
    /// members of its generation. The member recorded that meeting no later
    /// than this device did, since a responder records before it replies,
    /// and keeps that generation until the two meet in a later one, so it
    /// still dials it. At most one earlier address per member.
    fn switch(
        &self,
        hosting: &BTreeMap<EpochId, Option<vor_core::UnixSeconds>>,
    ) -> Result<Switch, VaultError> {
        let current = self.store.current_generation()?.epoch();
        let roster: BTreeSet<DeviceKey> = self.session.roster().devices().collect();
        let met: BTreeSet<EpochId> = self
            .store
            .admitted_generations()?
            .into_iter()
            .filter(|(device, generation)| roster.contains(device) && *generation < current)
            .map(|(_, generation)| generation)
            .collect();
        let mut previous = Vec::new();
        for held in self.store.generations()? {
            let epoch = held.epoch();
            if !met.contains(&epoch) || !hosting.contains_key(&epoch) {
                continue;
            }
            let authorized =
                self.member_discovery(|device| self.session.belonged_to(device, epoch))?;
            previous.push(self.own_service(&held, Discovery::Restricted(authorized))?);
        }
        Ok(if previous.is_empty() {
            Switch::Settled
        } else {
            Switch::Overlap {
                previous: Previous(previous),
            }
        })
    }

    /// What this device hosts under `access`.
    fn service_plan_for(&self, access: VaultAccess<'_>) -> Result<ServicePlan, VaultError> {
        let now = self.session.provider().unix_seconds()?;
        let generation = self.store.current_generation()?;
        // Every removal starts a generation, so the current one's members
        // are exactly the current members other than this device.
        let members = self.member_discovery(|_| true)?;
        let current = self.own_service(&generation, Discovery::Restricted(members.clone()))?;
        let hosting = self
            .store
            .hosting_lifetimes(now, self.session.onion_retention())?;
        let next_retirement = hosting.values().filter_map(|at| *at).min();
        let switch = self.switch(&hosting)?;
        if !access.role().is_committer() {
            return Ok(ServicePlan(
                Plan::Member {
                    current,
                    switch,
                    members,
                },
                next_retirement,
            ));
        }
        // Catch-up addresses, one per generation a lagging member may hold
        // other than the current one and the switch's earlier ones, which
        // already admit every member of their generations.
        let mut previous: BTreeMap<GenerationId, (AddressGeneration, BTreeSet<DiscoveryKey>)> =
            BTreeMap::new();
        let lagging: BTreeMap<DeviceKey, EpochId> = self
            .store
            .lagging_members()?
            .into_iter()
            .map(|member| (member.device(), member.floor()))
            .collect();
        for (device, keys) in self.session.roster().transport_keys() {
            let Some(&floor) = lagging.get(&device) else {
                continue;
            };
            for epoch in Self::lagging_epochs(floor, self.epoch()) {
                let held = self.generation_at(epoch)?;
                if !hosting.contains_key(&held.epoch())
                    || held.id() == generation.id()
                    || switch
                        .previous()
                        .iter()
                        .any(|left| left.generation == held.id())
                {
                    continue;
                }
                previous
                    .entry(held.id())
                    .or_insert_with(|| (held, BTreeSet::new()))
                    .1
                    .insert(keys.discovery());
            }
        }
        let previous = previous
            .into_values()
            .map(|(held, authorized)| self.own_service(&held, Discovery::Restricted(authorized)))
            .collect::<Result<_, VaultError>>()?;
        let device = self.device_id()?;
        let service = |invitation, seed, until: vor_core::time::UnixSeconds| InvitationService {
            invitation,
            secret: DeviceSecrets::invitation_service(
                &self.master_key,
                self.session.group_id(),
                device,
                seed,
            ),
            expires_at: until,
        };
        // An invitation that ended before admission keeps its address while
        // its marker lasts, answering its joiner that it ended.
        let answerable = self
            .store
            .answerable_invitations(now, self.session.committer())?;
        let ended = self.store.ended_invitations(now)?;
        let invitations = answerable
            .iter()
            .map(|row| service(row.id(), row.seed(), row.answerable_until()))
            .chain(
                ended
                    .iter()
                    .map(|marker| service(marker.id(), marker.seed(), marker.until())),
            )
            .collect();
        Ok(ServicePlan(
            Plan::Committer {
                current,
                switch,
                previous,
                invitations,
                members,
            },
            next_retirement,
        ))
    }

    /// The discovery keys of the current members other than this device
    /// that `include` keeps.
    fn member_discovery(
        &self,
        include: impl Fn(DeviceKey) -> bool,
    ) -> Result<BTreeSet<DiscoveryKey>, VaultError> {
        let local = self.device_id()?;
        Ok(self
            .session
            .roster()
            .transport_keys()
            .filter(|(device, _)| *device != local && include(*device))
            .map(|(_, keys)| keys.discovery())
            .collect())
    }

    /// The addresses to try, in turn, for member `device`, newest generation
    /// first. The owner reaches a lagging member at the addresses of the
    /// epochs it can still hold. Everyone else dials every generation it
    /// keeps that `device` belonged to, among them the one where the two last
    /// met, which `device` still hosts. A device
    /// that joined also reaches the owner, last, at the invitation it joined
    /// through, which the owner answers until that device first reaches one
    /// of the owner's own addresses. Empty when `device` is not a member.
    fn dial_candidates_for(
        &self,
        access: VaultAccess<'_>,
        device: DeviceKey,
    ) -> Result<Vec<Contact>, VaultError> {
        let current = self.store.current_generation()?;
        let floor = match access.role() {
            Role::Committer(committer) => committer.lagging_floor(device)?,
            Role::Member(_) => None,
        };
        let generations = if let Some(floor) = floor {
            self.catch_up_generations(floor)?
        } else {
            self.kept_generations(device, current.id())?
        };
        let mut candidates = generations
            .iter()
            .filter_map(|generation| self.session.contact_in(device, generation).transpose())
            .collect::<Result<Vec<_>, _>>()?;
        if !candidates.is_empty() {
            candidates.extend(
                self.session
                    .joined_through()
                    .filter(|(_, contact)| contact.device() == device)
                    .map(|(_, contact)| contact.clone()),
            );
        }
        Ok(candidates)
    }

    /// The address generation `contact` belongs to, among those this device
    /// keeps.
    pub(crate) fn generation_of(
        &self,
        contact: &Contact,
    ) -> Result<Option<GenerationId>, VaultError> {
        for held in self.store.generations()? {
            if self
                .session
                .contact_in(contact.device(), &held)?
                .is_some_and(|candidate| candidate.address() == contact.address())
            {
                return Ok(Some(held.id()));
            }
        }
        Ok(None)
    }

    /// The generations of the epochs a lagging member at `floor` may hold,
    /// newest first, each once.
    fn catch_up_generations(&self, floor: EpochId) -> Result<Vec<AddressGeneration>, VaultError> {
        let mut held: Vec<AddressGeneration> = Vec::new();
        for epoch in Self::lagging_epochs(floor, self.epoch()) {
            let generation = self.generation_at(epoch)?;
            if held.iter().all(|seen| seen.id() != generation.id()) {
                held.push(generation);
            }
        }
        Ok(held)
    }

    /// Every generation this device keeps that `device` belonged to, and the
    /// current one, newest first: among them the one where the two last
    /// met, which `device` still hosts.
    fn kept_generations(
        &self,
        device: DeviceKey,
        current: GenerationId,
    ) -> Result<Vec<AddressGeneration>, VaultError> {
        let mut kept: Vec<AddressGeneration> = self
            .store
            .generations()?
            .into_iter()
            .filter(|held| held.id() == current || self.session.belonged_to(device, held.epoch()))
            .collect();
        kept.reverse();
        Ok(kept)
    }

    /// This device's own discovery secret in the vault, which a restricted
    /// service authorises by its public half.
    #[must_use]
    pub fn discovery_secret(&self) -> &DiscoverySecret {
        self.secrets.discovery()
    }
}

impl VaultAccess<'_> {
    #[must_use]
    pub fn onion_retention(&self) -> vor_crypto::OnionRetention {
        self.vault.session.onion_retention()
    }

    /// This device's current address generation.
    ///
    /// # Errors
    /// Propagates current address-generation storage and decoding errors.
    pub fn address_generation(&self) -> Result<GenerationId, VaultError> {
        Ok(self.vault.store.current_generation()?.id())
    }

    /// What this device hosts now.
    ///
    /// # Errors
    /// Propagates clock, membership, stored generation, hosting lifetime, and
    /// invitation errors while constructing the current service plan.
    pub fn service_plan(&self) -> Result<ServicePlan, VaultError> {
        self.vault.service_plan_for(*self)
    }

    /// The addresses to try, in turn, for member `device`, newest generation
    /// first (`Vault::dial_candidates_for`). Empty when `device` is not a
    /// member.
    ///
    /// # Errors
    /// Propagates generation, catch-up, and contact derivation errors. A device
    /// outside the current roster produces an empty list.
    pub fn dial_candidates(&self, device: DeviceKey) -> Result<Vec<Contact>, VaultError> {
        self.vault.dial_candidates_for(*self, device)
    }
}
