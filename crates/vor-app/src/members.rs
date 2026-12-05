use crate::error::CommandPhase;
use crate::AppError;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use vor_core::vault::{AccessLevel, MemberAccess};
use vor_crypto::membership::{RejectionReason, RemovalId};
use vor_crypto::pairing::InvitationId;
use vor_ids::DeviceKey;
use vor_vault::{
    evidence::{Evidence, Refusal},
    members::{JoinVerification, MembershipView, VerificationStatus},
};

#[derive(Clone, Copy)]
pub(crate) enum Command {
    Request(DeviceKey),
    MarkVerified(DeviceKey),
    Approve(RemovalId),
    NameCommitter(DeviceKey),
    Cancel(InvitationId),
}
impl crate::Application {
    /// The members of the shared vault `shared`, as this device knows them.
    pub(crate) fn membership(&self, shared: crate::SharedRef) -> Result<crate::Reply, AppError> {
        let session = self.local.shared(shared)?;
        let ready = session.reachable_invitations();
        let local = session.vault();
        let elsewhere = self.approvals_elsewhere(&local)?;
        let removals = crate::bundles::approved_removals(&self.local.home()?.home)?;
        let group = local.group_id();
        let vault = local.view().member_for_command()?;
        let governed = self.governs(vault)?;
        let returning = |device: DeviceKey| removals.returning(group, device);
        Ok(crate::Reply::Members {
            membership: MembershipReply::of(vault, &ready, governed, &returning)?
                .elsewhere(vault, governed, elsewhere)?,
        })
    }

    /// The paired computer that keeps the authority key of the vault
    /// `local`, as this vault learned it.
    fn approvals_elsewhere(
        &self,
        local: &vor_vault::local::LocalVault,
    ) -> Result<Option<crate::bundles::ComputerRef>, AppError> {
        let Some(crate::bundles::ApprovalsOn { computer, .. }) =
            local.device_setting::<crate::bundles::ApprovalsOn>()?
        else {
            return Ok(None);
        };
        let pairings = crate::bundles::pairings(&self.local.home()?.home)?;
        Ok(Some(crate::bundles::ComputerRef::of(
            computer,
            pairings.get(&computer),
        )))
    }

    /// Carry out `command` in the shared vault `shared`. What needs the
    /// vault's authority, a join waiting for it included, answers with the
    /// plan to approve and changes nothing yet.
    pub(crate) fn members(
        &mut self,
        shared: crate::SharedRef,
        command: Command,
    ) -> Result<crate::Reply, AppError> {
        let vault = crate::VaultName::Shared(shared);
        let ask = {
            let local = self.local.shared(shared)?.vault();
            let view = local.view();
            let engine = view.member_for_command()?;
            let governed = self.governs(engine)?;
            match command {
                Command::MarkVerified(device) if governed && waits(engine, device)? => {
                    Some(vor_vault::approve::Ask::Join(device))
                }
                Command::Approve(request) => {
                    self.require_governed(engine)?;
                    Some(vor_vault::approve::Ask::Removal(request))
                }
                Command::NameCommitter(device) => {
                    self.require_governed(engine)?;
                    Some(vor_vault::approve::Ask::Committer(device))
                }
                Command::Request(_) | Command::MarkVerified(_) | Command::Cancel(_) => None,
            }
        };
        if let Some(ask) = ask {
            if let Some(reply) = self.plan_for(vault, &ask)? {
                return Ok(reply);
            }
            return self.membership(shared);
        }
        {
            let mut local = self.local.shared(shared)?.vault();
            let mut engine = local.state().member_for_command()?;
            match command {
                Command::Request(device) => {
                    engine.request_removal(device).map_err(AppError::from)?;
                }
                Command::MarkVerified(device) => {
                    engine
                        .access_mut()
                        .map_err(AppError::from)?
                        .mark_verified(device)
                        .map_err(AppError::from)?;
                }
                Command::Cancel(invitation) => {
                    engine
                        .access_mut()
                        .map_err(AppError::from)?
                        .cancel_invitation(invitation)
                        .map_err(AppError::from)?;
                }
                Command::Approve(_) | Command::NameCommitter(_) => {}
            }
        }
        self.membership(shared)
    }
}

/// Whether the join of `device` waits for the authority's approval in
/// `vault`.
fn waits(vault: &vor_vault::Vault, device: DeviceKey) -> Result<bool, AppError> {
    Ok(vault
        .unapproved_requests()
        .map_err(AppError::from)?
        .iter()
        .any(|(_, asked)| {
            matches!(asked, vor_crypto::approvals::Asked::Join { admission, .. } if admission.device == device)
        }))
}

#[derive(Serialize)]
pub struct MembershipReply {
    local: String,
    /// The member that answers invitations and orders every change.
    committer: String,
    members: Vec<MemberReply>,
    pending: Vec<RemovalReply>,
    declined: Vec<DeclinedReply>,
    /// On every member: each device that has not caught up with a removal,
    /// as the committer's lag notice names it.
    revocation_lag: Vec<LagReply>,
    /// On the committer: every open invitation.
    invitations: Vec<InvitationReply>,
    /// Whether this home's authority approves for the vault.
    authority: bool,
    /// On the device holding the vault's authority key: every join and
    /// removal waiting for this person's approval.
    awaiting: Vec<AwaitingReply>,
    /// The paired computer that keeps the vault's authority key, when it
    /// is another computer of this person's.
    #[serde(skip_serializing_if = "Option::is_none")]
    approvals_on: Option<crate::bundles::ComputerRef>,
    /// With the authority key on that computer: every join and removal
    /// waiting for this person's approval there.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    awaiting_elsewhere: Vec<AwaitingReply>,
}
/// One request waiting for the approval of the person holding the vault's
/// authority key. A join shows the join code this device derived from the
/// request itself and, on the device holding the authority key, whether
/// its authority approved removing the joining device before
/// (`bundles::ApprovedRemovals`); marking that code verified lets the
/// device in.
#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum AwaitingReply {
    Join {
        device: String,
        role: Role,
        code: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        returning: Option<bool>,
    },
    Removal {
        request: String,
        device: String,
    },
}
impl AwaitingReply {
    /// `asked` as this person sees it: a join marked returning as
    /// `returning`, the authority's record, says for its device, on the
    /// device holding that record.
    fn of(
        asked: vor_crypto::approvals::Asked,
        returning: Option<&dyn Fn(DeviceKey) -> bool>,
    ) -> Self {
        match asked {
            vor_crypto::approvals::Asked::Join { admission, code } => Self::Join {
                device: vor_ids::hex_id::encode_bytes(admission.device.as_bytes()),
                role: AccessLevel::Member(admission.access).into(),
                code: code.to_string(),
                returning: returning.map(|returning| returning(admission.device)),
            },
            vor_crypto::approvals::Asked::Removal { id, device, .. } => Self::Removal {
                request: vor_ids::hex_id::encode_bytes(id.to_bytes()),
                device: vor_ids::hex_id::encode_bytes(device.as_bytes()),
            },
        }
    }
}
#[derive(Serialize)]
struct InvitationReply {
    invitation: String,
    expires_at: vor_core::UnixSeconds,
    /// Its address is reachable.
    ready: bool,
    /// The joining device this invitation holds until the owner marks its
    /// join code verified, with that code.
    #[serde(skip_serializing_if = "Option::is_none")]
    held: Option<HeldReply>,
}
#[derive(Serialize)]
struct HeldReply {
    device: String,
    code: String,
}
/// The join code this device keeps for a member, and its own check of it.
#[derive(Serialize)]
struct VerificationReply {
    code: String,
    status: Verification,
}
#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum Verification {
    Unverified,
    Verified,
}
impl From<JoinVerification> for VerificationReply {
    fn from(verification: JoinVerification) -> Self {
        Self {
            code: verification.code.to_string(),
            status: match verification.status {
                VerificationStatus::Unverified => Verification::Unverified,
                VerificationStatus::Verified => Verification::Verified,
            },
        }
    }
}
/// One device that has not seen a removal: the removed devices it has not
/// seen, or that the removal came before this device joined; whether the
/// current committer cannot bring it across; and on the committer, the
/// removed devices that can still tell when the committer is online.
#[derive(Serialize)]
struct LagReply {
    device: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    removed: Option<Vec<String>>,
    before_you_joined: bool,
    stranded: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    exposed_to: Option<Vec<String>>,
}
#[derive(Serialize)]
struct MemberReply {
    device: String,
    role: Role,
    /// What this device refused from the member, when there is any.
    #[serde(skip_serializing_if = "Option::is_none")]
    evidence: Option<EvidenceReply>,
    /// The join code this device keeps for the member, when the two joined
    /// through each other.
    #[serde(skip_serializing_if = "Option::is_none")]
    verification: Option<VerificationReply>,
}
/// Local refusal counts for the owner's removal decision. They do not prove
/// which software the peer runs or its intent. Vor removes no one on this alone.
#[derive(Serialize, Debug, PartialEq, Eq)]
struct EvidenceReply {
    forged: u64,
    membership_change: u64,
    foreign_request: u64,
    past_cap: u64,
}
impl EvidenceReply {
    fn of(evidence: &Evidence) -> Option<Self> {
        if evidence.is_empty() {
            return None;
        }
        let count = |refusal| {
            evidence
                .refused(refusal)
                .map_or(0, std::num::NonZeroU64::get)
        };
        Some(Self {
            forged: count(Refusal::Forged),
            membership_change: count(Refusal::MembershipChange),
            foreign_request: count(Refusal::ForeignRequest),
            past_cap: count(Refusal::PastCap),
        })
    }
}
/// A member's level, as the members list and the status name it.
#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Admin,
    ReadWrite,
    Contributor,
    ReadOnly,
    /// The vault's blind mailbox: it keeps and passes on what members
    /// share and reads none of it.
    Mailbox,
}
impl From<AccessLevel> for Role {
    fn from(level: AccessLevel) -> Self {
        match level {
            AccessLevel::Admin => Self::Admin,
            AccessLevel::Member(MemberAccess::ReadWrite) => Self::ReadWrite,
            AccessLevel::Member(MemberAccess::Contributor) => Self::Contributor,
            AccessLevel::Member(MemberAccess::ReadOnly) => Self::ReadOnly,
            AccessLevel::Member(MemberAccess::Mailbox) => Self::Mailbox,
        }
    }
}
#[derive(Serialize)]
struct RemovalReply {
    request: String,
    device: String,
}
#[derive(Serialize)]
struct DeclinedReply {
    request: String,
    device: String,
    reason: Declined,
}
#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum Declined {
    AlreadyRemoved,
    RequesterRemoved,
    TargetIsOwner,
}

impl MembershipReply {
    pub(crate) fn of(
        vault: &vor_vault::Vault,
        ready: &BTreeSet<InvitationId>,
        governed: bool,
        returning: &dyn Fn(DeviceKey) -> bool,
    ) -> Result<Self, AppError> {
        let view = vault.membership_view().map_err(AppError::from)?;
        let committer = view.committer == view.local;
        let access = vault.access().map_err(AppError::from)?;
        let hex = |device: &DeviceKey| vor_ids::hex_id::encode_bytes(device.as_bytes());
        let exposed: std::collections::BTreeMap<DeviceKey, Vec<String>> = if committer {
            access
                .lagging_members()
                .map_err(AppError::from)?
                .into_iter()
                .map(|member| (member.device, member.exposed_to.iter().map(hex).collect()))
                .collect()
        } else {
            std::collections::BTreeMap::new()
        };
        let lagging = vault
            .revocation_lag()
            .map_err(AppError::from)?
            .into_iter()
            .map(|lag| {
                let (removed, before_you_joined) = match lag.unseen {
                    vor_crypto::lag::Unseen::Removals(devices) => {
                        (Some(devices.iter().map(hex).collect()), false)
                    }
                    vor_crypto::lag::Unseen::BeforeYouJoined => (None, true),
                };
                LagReply {
                    device: hex(&lag.device),
                    removed,
                    before_you_joined,
                    stranded: lag.stranded,
                    exposed_to: exposed.get(&lag.device).cloned(),
                }
            })
            .collect();
        let invitations = if committer {
            access
                .open_invitations()
                .map_err(AppError::from)?
                .into_iter()
                .map(|open| {
                    let held = match open.held {
                        Some(device) => access
                            .join_verification(device)
                            .map_err(AppError::from)?
                            .map(|verification| HeldReply {
                                device: vor_ids::hex_id::encode_bytes(device.as_bytes()),
                                code: verification.code.to_string(),
                            }),
                        None => None,
                    };
                    Ok(InvitationReply {
                        invitation: vor_ids::hex_id::encode_bytes(open.id.as_bytes()),
                        expires_at: open.expires_at,
                        ready: ready.contains(&open.id),
                        held,
                    })
                })
                .collect::<Result<_, AppError>>()?
        } else {
            Vec::new()
        };
        Ok(Self::new(view, lagging, invitations, governed, returning))
    }

    /// This reply, naming `approvals_on`, the paired computer that keeps
    /// the authority key of `vault`, and what waits for approval there.
    fn elsewhere(
        mut self,
        vault: &vor_vault::Vault,
        governed: bool,
        approvals_on: Option<crate::bundles::ComputerRef>,
    ) -> Result<Self, AppError> {
        if approvals_on.is_some() && !governed {
            self.awaiting_elsewhere = vault
                .unapproved_requests()
                .map_err(AppError::from)?
                .into_iter()
                .map(|(_, asked)| AwaitingReply::of(asked, None))
                .collect();
            self.approvals_on = approvals_on;
        }
        Ok(self)
    }

    fn new(
        view: MembershipView,
        lagging: Vec<LagReply>,
        invitations: Vec<InvitationReply>,
        governed: bool,
        returning: &dyn Fn(DeviceKey) -> bool,
    ) -> Self {
        Self {
            approvals_on: None,
            awaiting_elsewhere: Vec::new(),
            revocation_lag: lagging,
            invitations,
            local: vor_ids::hex_id::encode_bytes(view.local.as_bytes()),
            committer: vor_ids::hex_id::encode_bytes(view.committer.as_bytes()),
            authority: governed,
            awaiting: if governed {
                view.awaiting
                    .into_iter()
                    .map(|asked| AwaitingReply::of(asked, Some(returning)))
                    .collect()
            } else {
                Vec::new()
            },
            members: view
                .members
                .into_iter()
                .map(|member| MemberReply {
                    device: vor_ids::hex_id::encode_bytes(member.device.as_bytes()),
                    evidence: EvidenceReply::of(&member.evidence),
                    verification: member.verification.map(VerificationReply::from),
                    role: member.level.into(),
                })
                .collect(),
            pending: view
                .pending
                .into_iter()
                .map(|request| RemovalReply {
                    request: vor_ids::hex_id::encode_bytes(request.id.to_bytes()),
                    device: vor_ids::hex_id::encode_bytes(request.device.as_bytes()),
                })
                .collect(),
            declined: view
                .declined
                .into_iter()
                .map(|request| DeclinedReply {
                    request: vor_ids::hex_id::encode_bytes(request.id.to_bytes()),
                    device: vor_ids::hex_id::encode_bytes(request.device.as_bytes()),
                    reason: match request.reason {
                        RejectionReason::TargetNotMember => Declined::AlreadyRemoved,
                        RejectionReason::RequesterNotMember => Declined::RequesterRemoved,
                        RejectionReason::TargetIsCommitter => Declined::TargetIsOwner,
                    },
                })
                .collect(),
        }
    }
}
/// Decode a device key from its canonical hexadecimal form.
///
/// # Errors
/// Returns a decoding error if the input is not a string in the required
/// hexadecimal form or does not represent a valid device key.
pub fn decode_device<'de, D: serde::Deserializer<'de>>(decoder: D) -> Result<DeviceKey, D::Error> {
    vor_ids::hex_id::decode(&String::deserialize(decoder)?)
        .map_err(|_| crate::refusal::refuse(crate::refusal::Refusal::Device))
}
/// A membership request or invitation identifier: 32 bytes in their one
/// text form.
fn decode_id<'de, D: serde::Deserializer<'de>>(decoder: D) -> Result<[u8; 32], D::Error> {
    crate::refusal::decode_hex32(decoder, crate::refusal::Refusal::MembershipId)
}
/// Decode a removal identifier from its canonical hexadecimal form.
///
/// # Errors
/// Returns a decoding error if the input is not a string in the required
/// hexadecimal form or does not represent a valid removal identifier.
pub fn decode_removal<'de, D: serde::Deserializer<'de>>(decoder: D) -> Result<RemovalId, D::Error> {
    decode_id(decoder).map(RemovalId::from_bytes)
}
/// Decode an invitation identifier from its canonical hexadecimal form.
///
/// # Errors
/// Returns a decoding error if the input is not a string in the required
/// hexadecimal form or does not represent a valid invitation identifier.
pub fn decode_invitation<'de, D: serde::Deserializer<'de>>(
    decoder: D,
) -> Result<InvitationId, D::Error> {
    decode_id(decoder).map(InvitationId::from_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The owner sees each open invitation, when it stops answering, whether
    /// its address is reachable yet.
    #[test]
    fn the_owner_sees_each_open_invitation() {
        let directory = vor_test_fixtures::vault_directory();
        let mut owner = vor_test_fixtures::owner_vault(
            &directory.path().join("owner.db"),
            vor_ids::GroupId::from_bytes([62; 32]),
            vor_test_fixtures::provider(3308, "member-0", &vor_test_fixtures::clock()),
        );
        let invitation = owner
            .create_invitation(&vor_test_fixtures::invitation_policy())
            .unwrap();
        let reply = serde_json::to_value(
            MembershipReply::of(&owner, &BTreeSet::new(), true, &|_: DeviceKey| false).unwrap(),
        )
        .unwrap();
        assert_eq!(
            reply["invitations"],
            serde_json::json!([{
                "invitation": vor_ids::hex_id::encode_bytes(invitation.id().as_bytes()),
                "expires_at": invitation.expires_at(),
                "ready": false,
            }])
        );
        let ready = [invitation.id()].into();
        let reply = serde_json::to_value(
            MembershipReply::of(&owner, &ready, true, &|_: DeviceKey| false).unwrap(),
        )
        .unwrap();
        assert_eq!(reply["invitations"][0]["ready"], true);
    }

    /// After a removal every member sees which devices have not caught up
    /// with it and whose removal they have not seen, from the committer's
    /// lag notice; the committer also sees which removed devices can still
    /// tell when its device is online.
    #[test]
    fn every_member_sees_who_has_not_caught_up_with_a_removal() {
        let directory = vor_test_fixtures::vault_directory();
        // Every member proves the owner's epoch before the removal.
        let mut vaults = vor_test_fixtures::vault_group(
            directory.path(),
            vor_ids::GroupId::from_bytes([61; 32]),
            4,
            3308,
            &vor_test_fixtures::clock(),
        );
        let lagging = vaults[1].device_id().unwrap();
        let removed = vaults[2].device_id().unwrap();
        vor_test_fixtures::remove(&mut vaults[0], removed);
        let (owner, others) = vaults.split_at_mut(1);
        for _ in 0..2 {
            vor_test_fixtures::sync(&mut others[2], &mut owner[0]).unwrap();
        }
        let hex = |device: DeviceKey| vor_ids::hex_id::encode_bytes(device.as_bytes());
        let lag = |vault: &vor_vault::Vault| {
            serde_json::to_value(
                MembershipReply::of(vault, &BTreeSet::new(), true, &|_: DeviceKey| false).unwrap(),
            )
            .unwrap()["revocation_lag"]
                .clone()
        };
        assert_eq!(
            lag(&owner[0]),
            serde_json::json!([{
                "device": hex(lagging),
                "removed": [hex(removed)],
                "before_you_joined": false,
                "stranded": false,
                "exposed_to": [hex(removed)],
            }])
        );
        assert_eq!(
            lag(&others[2]),
            serde_json::json!([{
                "device": hex(lagging),
                "removed": [hex(removed)],
                "before_you_joined": false,
                "stranded": false,
            }])
        );
    }

    /// A join from a device whose removal this home's authority approved
    /// waits for approval marked returning, from the authority's own
    /// record as the home keeps it; a join from a new device does not.
    #[test]
    fn a_join_from_a_removed_device_waits_marked_returning() {
        use vor_vault::DeviceSetting;
        let directory = vor_test_fixtures::vault_directory();
        let clock = vor_test_fixtures::clock();
        let group = vor_ids::GroupId::from_bytes([63; 32]);
        let mut vaults =
            vor_test_fixtures::vault_group(directory.path(), group, 2, 3309, &clock).into_iter();
        let mut owner = vaults.next().unwrap();
        let removed = vaults.next().unwrap().device_id().unwrap();
        let mut removals = crate::bundles::ApprovedRemovals::default();
        assert!(removals.approving(group, removed));
        vor_test_fixtures::remove(&mut owner, removed);
        let attempts: Vec<_> = ["returning", "fresh"]
            .into_iter()
            .map(|label| {
                let attempt = vor_test_fixtures::invited_attempt(
                    &mut owner,
                    &vor_test_fixtures::invitation_policy(),
                    vor_test_fixtures::provider(3309, label, &clock),
                );
                vor_test_fixtures::poll(&mut owner, &attempt, attempt.request()).unwrap();
                attempt
            })
            .collect();
        // The record names devices, so a join from a device in it is a
        // device coming back, whichever key it was drawn from here.
        let returning = attempts[0].device_id();
        assert!(removals.approving(group, returning));
        let removals = crate::bundles::ApprovedRemovals::decode(&removals.encode()).unwrap();
        assert!(removals.returning(group, removed));
        let reply = serde_json::to_value(
            MembershipReply::of(&owner, &BTreeSet::new(), true, &|device: DeviceKey| {
                removals.returning(group, device)
            })
            .unwrap(),
        )
        .unwrap();
        let returning = vor_ids::hex_id::encode_bytes(returning.as_bytes());
        let joins: Vec<_> = reply["awaiting"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|waiting| waiting["kind"] == "join")
            .map(|waiting| {
                (
                    waiting["device"].as_str().unwrap().to_owned(),
                    waiting["returning"].as_bool().unwrap(),
                )
            })
            .collect();
        assert_eq!(joins.len(), 2, "{joins:?}");
        for (device, is_returning) in joins {
            assert_eq!(is_returning, device == returning, "{device}");
        }
    }
}
