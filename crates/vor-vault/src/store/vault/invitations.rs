//! The owner's invitations. Each one is a row with one lifecycle:
//!
//! - **open**: any holder may redeem it until its signed expiry;
//! - **claimed**: the one request that redeemed it holds it, and only that
//!   joiner is answered, until the bound lifetime ends;
//! - **ended**: the row is gone. A claimed invitation ends at its joiner's
//!   first admitted connection, when its device leaves the roster, when the
//!   owner cancels it, or at the bound lifetime.
//!
//! A joining device tells on its own clock when its invitation's time ran
//! out ([`invitation_answers_until`]), so an invitation whose time ran out
//! leaves nothing behind. One the owner cancels early refuses its request
//! and leaves an ended marker: the
//! invitation's address seed and the refused request, until the joiner's own
//! clock would tell it. That joiner alone hears that it ended, and nothing
//! more.
//!
//! Every row holds one of `MAX_OPEN_INVITATIONS` slots, so every ending
//! before admission frees one. Up to `MAX_OPEN_INVITATIONS` markers are kept
//! besides. A new invitation never takes a marker's place; an early ending
//! while that many markers are kept leaves its joiner to its own clock.
use super::{advance_generation, encode_membership, EntryStore};
use crate::store::{column, Column, Sql, StoreError, Table};
use rusqlite::{params, Connection, OptionalExtension, Transaction};
use std::time::Duration;
use vor_core::{admission::InvitationPolicy, time::UnixSeconds};
use vor_crypto::pairing::{AccessRequestId, Invitation, InvitationId, VerifiedAccessRequest};
use vor_ids::{DeviceKey, GroupId};
use vor_keys::InvitationSeed;
use zeroize::Zeroizing;

/// The most invitations the owner keeps at once, open or claimed; each one
/// is an address the owner hosts while it is answerable.
pub const MAX_OPEN_INVITATIONS: u64 = 32;

/// How long a claimed invitation answers its joiner.
pub const BOUND_INVITATION_LIFETIME: Duration = Duration::from_hours(30 * 24);

/// How far a joining device's request may have come at the owner, as the
/// joining device knows it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JoinerContact {
    /// The owner never answered its hello, so it never saw the request.
    Unanswered,
    /// The owner answered its hello, so it may have bound the request, which
    /// it then answers past the invitation's signed expiry.
    Answered,
}

/// The latest the owner answers a joiner in `contact` for an invitation
/// whose signed expiry is `expires`. The joining device's own clock ends its
/// invitation there, and a marker lasts until then. An invitation is bound
/// before its expiry, so its bound lifetime ends by one bound lifetime after
/// it.
///
/// # Errors
/// Returns an invalid-time argument error if the answered invitation's bound
/// lifetime would exceed the supported timestamp range.
pub fn invitation_answers_until(
    expires: UnixSeconds,
    contact: JoinerContact,
) -> Result<UnixSeconds, StoreError> {
    match contact {
        JoinerContact::Unanswered => Ok(expires),
        JoinerContact::Answered => expires
            .checked_add(BOUND_INVITATION_LIFETIME)
            .ok_or(StoreError::Argument(crate::store::InvalidArgument::Time)),
    }
}

/// One stored invitation, decoded at the SQL boundary.
pub(crate) enum InvitationRow {
    Open(OpenInvitation),
    Claimed(ClaimedInvitation),
}

/// Unused; it answers any holder until the invitation's signed expiry.
pub(crate) struct OpenInvitation {
    invitation: Invitation,
    seed: InvitationSeed,
}

/// Redeemed by `request`, whose device alone it answers until `until`. It
/// keeps the invitation, so admission can check the request against it.
pub(crate) struct ClaimedInvitation {
    invitation: Invitation,
    request: AccessRequestId,
    seed: InvitationSeed,
    until: UnixSeconds,
}

impl ClaimedInvitation {
    #[must_use]
    pub(crate) fn invitation(&self) -> &Invitation {
        &self.invitation
    }
    #[must_use]
    pub(crate) fn request(&self) -> AccessRequestId {
        self.request
    }
}

impl InvitationRow {
    #[must_use]
    pub(crate) fn invitation(&self) -> &Invitation {
        match self {
            Self::Open(row) => &row.invitation,
            Self::Claimed(row) => &row.invitation,
        }
    }
    #[must_use]
    pub(crate) fn id(&self) -> InvitationId {
        self.invitation().id()
    }
    #[must_use]
    pub(crate) fn seed(&self) -> &InvitationSeed {
        match self {
            Self::Open(row) => &row.seed,
            Self::Claimed(row) => &row.seed,
        }
    }
    /// When the invitation stops answering: its signed expiry while open,
    /// the end of the bound lifetime once claimed.
    #[must_use]
    pub(crate) fn answerable_until(&self) -> UnixSeconds {
        match self {
            Self::Open(row) => row.invitation.expires_at(),
            Self::Claimed(row) => row.until,
        }
    }
}

/// What ending an invitation did.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Ended {
    /// The invitation was open; no request held it.
    Unused,
    /// The claiming request was refused before admission.
    Refused(AccessRequestId),
    /// The claiming request was admitted; its device never met the owner
    /// within the bound lifetime.
    Admitted,
}

/// Whether a joiner naming an invitation is answered.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum InvitationStanding {
    /// Open and unexpired, or claimed within its bound lifetime.
    Answerable,
    /// It ended before admitting `request`, which alone hears so.
    Ended(AccessRequestId),
}

/// The marker of an invitation that ended before admission.
pub(crate) struct EndedInvitation {
    id: InvitationId,
    seed: InvitationSeed,
    until: UnixSeconds,
}

impl EndedInvitation {
    #[must_use]
    pub(crate) fn id(&self) -> InvitationId {
        self.id
    }
    #[must_use]
    pub(crate) fn seed(&self) -> &InvitationSeed {
        &self.seed
    }
    /// When the marker goes, and with it the invitation's address.
    #[must_use]
    pub(crate) fn until(&self) -> UnixSeconds {
        self.until
    }
}

fn ended_corrupt(column: Column) -> StoreError {
    StoreError::Corrupt {
        table: Table::EndedInvitations,
        column,
    }
}

fn ended_array(bytes: &[u8], column: Column) -> Result<[u8; 32], StoreError> {
    <[u8; 32]>::try_from(bytes).map_err(|_| ended_corrupt(column))
}

/// The time at which an invitation stops answering, in SQL.
const ANSWERABLE_UNTIL: &str = "coalesce(i.bound_until, i.expires)";
/// Whether the claiming request of invitation row `i` was admitted, in SQL.
const ADMITTED: &str =
    "EXISTS(SELECT 1 FROM membership_requests m WHERE m.kind = 0 AND m.id = i.request AND m.receipt IS NOT NULL)";
/// The columns `RawInvitation::read` decodes, in order.
const COLUMNS: &str = "i.id, i.secret, CASE WHEN typeof(i.policy)='blob' AND length(i.policy)<=256 THEN i.policy ELSE NULL END, i.seed, i.expires, i.request, i.device, i.bound_until";

fn corrupt(column: Column) -> StoreError {
    StoreError::Corrupt {
        table: Table::Invitations,
        column,
    }
}

fn id_array(bytes: &[u8], column: Column) -> Result<[u8; 32], StoreError> {
    <[u8; 32]>::try_from(bytes).map_err(|_| corrupt(column))
}

struct RawInvitation {
    id: Vec<u8>,
    secret: Zeroizing<String>,
    policy: Option<Vec<u8>>,
    seed: Zeroizing<Vec<u8>>,
    expires: UnixSeconds,
    request: Option<Vec<u8>>,
    /// The claiming device, checked to be a device key.
    device: Option<DeviceKey>,
    until: Option<UnixSeconds>,
}

impl RawInvitation {
    fn read(row: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            id: column(row, 0, Table::Invitations, Column::Id)?,
            secret: Zeroizing::new(column(row, 1, Table::Invitations, Column::Secret)?),
            policy: column(row, 2, Table::Invitations, Column::Policy)?,
            seed: Zeroizing::new(column(row, 3, Table::Invitations, Column::Seed)?),
            expires: column::<Sql<UnixSeconds>>(row, 4, Table::Invitations, Column::Expires)?.0,
            request: column(row, 5, Table::Invitations, Column::Request)?,
            device: column::<Option<Sql<DeviceKey>>>(row, 6, Table::Invitations, Column::Device)?
                .map(|device| device.0),
            until: column::<Option<Sql<UnixSeconds>>>(row, 7, Table::Invitations, Column::Until)?
                .map(|until| until.0),
        })
    }

    fn decode(self, group: GroupId, committer: DeviceKey) -> Result<InvitationRow, StoreError> {
        let claim = match (self.request, self.device, self.until) {
            (None, None, None) => None,
            (Some(request), Some(_), Some(until)) => Some((request, until)),
            _ => return Err(corrupt(Column::Request)),
        };
        let id = InvitationId::from_bytes(id_array(&self.id, Column::Id)?);
        let seed = InvitationSeed::from_bytes(id_array(&self.seed, Column::Seed)?);
        let expires = self.expires;
        let _: InvitationPolicy =
            borsh::from_slice(&self.policy.ok_or_else(|| corrupt(Column::Policy))?)
                .map_err(|_| corrupt(Column::Policy))?;
        let invitation = Invitation::decode(&self.secret).map_err(|_| corrupt(Column::Secret))?;
        if invitation.committer().device() != committer
            || invitation.id() != id
            || invitation.group() != group
            || invitation.expires_at() != expires
        {
            return Err(corrupt(Column::Secret));
        }
        match claim {
            None => Ok(InvitationRow::Open(OpenInvitation { invitation, seed })),
            Some((request, until)) => Ok(InvitationRow::Claimed(ClaimedInvitation {
                invitation,
                request: AccessRequestId::from_bytes(id_array(&request, Column::Request)?),
                seed,
                until,
            })),
        }
    }
}

fn read_row(
    conn: &Connection,
    group: GroupId,
    committer: DeviceKey,
    id: InvitationId,
) -> Result<Option<InvitationRow>, StoreError> {
    conn.query_row(
        &format!("SELECT {COLUMNS} FROM invitations i WHERE i.id = ?"),
        params![id.as_bytes().as_slice()],
        RawInvitation::read,
    )
    .optional()?
    .map(|raw| raw.decode(group, committer))
    .transpose()
}

impl EntryStore {
    /// The stored invitation `id`, whatever its state.
    pub(crate) fn invitation(
        &self,
        id: InvitationId,
        committer: DeviceKey,
    ) -> Result<Option<InvitationRow>, StoreError> {
        read_row(&self.conn, self.group_id, committer, id)
    }

    /// The pre-shared key of every first message to invitation `id`'s
    /// address, while the owner keeps its row or its ended marker.
    pub(crate) fn invitation_psk(
        &self,
        id: InvitationId,
    ) -> Result<Option<vor_crypto::noise::InvitationPsk>, StoreError> {
        self.conn
            .query_row(
                "SELECT psk FROM invitations WHERE id = ?1
                 UNION ALL SELECT psk FROM ended_invitations WHERE id = ?1 LIMIT 1",
                params![id.as_bytes().as_slice()],
                |row| column::<Vec<u8>>(row, 0, Table::Invitations, Column::Psk),
            )
            .optional()?
            .map(|psk| {
                <[u8; 32]>::try_from(psk.as_slice())
                    .map(|psk| vor_crypto::noise::InvitationPsk::from_bytes(&psk))
                    .map_err(|_| corrupt(Column::Psk))
            })
            .transpose()
    }

    /// Whether a joiner naming `id` is answered now, and how.
    pub(crate) fn invitation_standing(
        &self,
        id: InvitationId,
        now: UnixSeconds,
    ) -> Result<Option<InvitationStanding>, StoreError> {
        let answerable: bool = self.conn.query_row(
            &format!(
                "SELECT EXISTS(SELECT 1 FROM invitations i WHERE i.id = ? AND {ANSWERABLE_UNTIL} > ?)"
            ),
            params![id.as_bytes().as_slice(), Sql(now)],
            |row| row.get(0),
        )?;
        if answerable {
            return Ok(Some(InvitationStanding::Answerable));
        }
        self.conn
            .query_row(
                "SELECT request FROM ended_invitations WHERE id = ? AND until > ?",
                params![id.as_bytes().as_slice(), Sql(now)],
                |row| column::<Vec<u8>>(row, 0, Table::EndedInvitations, Column::Request),
            )
            .optional()?
            .map(|request| {
                Ok(InvitationStanding::Ended(AccessRequestId::from_bytes(
                    ended_array(&request, Column::Request)?,
                )))
            })
            .transpose()
    }

    /// The marker of every invitation that ended before admission and is
    /// still answered as ended at `now`.
    pub(crate) fn ended_invitations(
        &self,
        now: UnixSeconds,
    ) -> Result<Vec<EndedInvitation>, StoreError> {
        let mut statement = self
            .conn
            .prepare("SELECT id, seed, until FROM ended_invitations WHERE until > ? ORDER BY id")?;
        let rows = statement.query_map(params![Sql(now)], |row| {
            Ok((
                column::<Vec<u8>>(row, 0, Table::EndedInvitations, Column::Id)?,
                Zeroizing::new(column::<Vec<u8>>(
                    row,
                    1,
                    Table::EndedInvitations,
                    Column::Seed,
                )?),
                column::<Sql<UnixSeconds>>(row, 2, Table::EndedInvitations, Column::Until)?.0,
            ))
        })?;
        rows.map(|row| {
            let (id, seed, until) = row?;
            Ok(EndedInvitation {
                id: InvitationId::from_bytes(ended_array(&id, Column::Id)?),
                seed: InvitationSeed::from_bytes(ended_array(&seed, Column::Seed)?),
                until,
            })
        })
        .collect()
    }

    /// Drop the markers that lapsed by `now`. Whether any went.
    pub(crate) fn forget_ended_invitations(
        &mut self,
        now: UnixSeconds,
    ) -> Result<bool, StoreError> {
        Ok(self.conn.execute(
            "DELETE FROM ended_invitations WHERE until <= ?",
            params![Sql(now)],
        )? > 0)
    }

    /// Every invitation still answerable at `now`.
    pub(crate) fn answerable_invitations(
        &self,
        now: UnixSeconds,
        committer: DeviceKey,
    ) -> Result<Vec<InvitationRow>, StoreError> {
        let mut statement = self.conn.prepare(&format!(
            "SELECT {COLUMNS} FROM invitations i WHERE {ANSWERABLE_UNTIL} > ? ORDER BY i.id"
        ))?;
        let rows = statement.query_map(params![Sql(now)], RawInvitation::read)?;
        rows.map(|row| row?.decode(self.group_id, committer))
            .collect()
    }

    /// End every invitation that stopped answering by `now`, refusing the
    /// requests of claimed ones never admitted.
    pub(crate) fn expire_invitations(
        &mut self,
        now: UnixSeconds,
    ) -> Result<Vec<Ended>, StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let lapsed = {
            let mut statement = tx.prepare(&format!(
                "SELECT i.id, i.request, {ADMITTED} FROM invitations i WHERE {ANSWERABLE_UNTIL} <= ? ORDER BY i.id"
            ))?;
            let rows = statement.query_map(params![Sql(now)], |row| {
                Ok((
                    column::<Vec<u8>>(row, 0, Table::Invitations, Column::Id)?,
                    column::<Option<Vec<u8>>>(row, 1, Table::Invitations, Column::Request)?,
                    row.get::<_, bool>(2)?,
                ))
            })?;
            rows.collect::<Result<Vec<_>, _>>()?
        };
        let mut ended = Vec::with_capacity(lapsed.len());
        for (id, request, admitted) in lapsed {
            ended.push(match (request, admitted) {
                (Some(request), false) => {
                    refuse(&tx, &request, Marker::Unmarked)?;
                    Ended::Refused(AccessRequestId::from_bytes(id_array(
                        &request,
                        Column::Request,
                    )?))
                }
                (Some(_), true) => {
                    tx.execute("DELETE FROM invitations WHERE id = ?", params![id])?;
                    Ended::Admitted
                }
                (None, _) => {
                    tx.execute("DELETE FROM invitations WHERE id = ?", params![id])?;
                    Ended::Unused
                }
            });
        }
        tx.commit()?;
        Ok(ended)
    }

    /// End invitation `id` before admission: an open one goes unused, and a
    /// claimed one refuses its request. An admitted request's invitation
    /// ends only through its member.
    pub(crate) fn end_invitation(
        &mut self,
        id: InvitationId,
        now: UnixSeconds,
    ) -> Result<Ended, StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let row: Option<(Option<Vec<u8>>, bool)> = tx
            .query_row(
                &format!("SELECT i.request, {ADMITTED} FROM invitations i WHERE i.id = ?"),
                params![id.as_bytes().as_slice()],
                |row| {
                    Ok((
                        column(row, 0, Table::Invitations, Column::Request)?,
                        row.get(1)?,
                    ))
                },
            )
            .optional()?;
        let ended = match row {
            None | Some((_, true)) => {
                return Err(StoreError::Stale(crate::store::StaleState::Invitation))
            }
            Some((None, false)) => {
                tx.execute(
                    "DELETE FROM invitations WHERE id = ?",
                    params![id.as_bytes().as_slice()],
                )?;
                Ended::Unused
            }
            Some((Some(request), false)) => {
                refuse(&tx, &request, Marker::Until(now))?;
                Ended::Refused(AccessRequestId::from_bytes(id_array(
                    &request,
                    Column::Request,
                )?))
            }
        };
        tx.commit()?;
        Ok(ended)
    }

    /// `device` proved over an admitted connection that it holds the grant
    /// its invitation admitted, so that invitation answers nobody again.
    /// Whether an invitation ended.
    pub(crate) fn finish_invitation(&mut self, device: DeviceKey) -> Result<bool, StoreError> {
        let changed = self.conn.execute(
            "DELETE FROM invitations WHERE device = ?",
            params![device.as_bytes().as_slice()],
        )? > 0;
        Ok(changed)
    }

    /// How many claimed requests are on their way in: each holds a seat.
    pub(crate) fn reserved_seats(&self) -> Result<usize, StoreError> {
        let pending: u64 = self.conn.query_row(
            &format!(
                "SELECT count(*) FROM invitations i WHERE i.request IS NOT NULL AND NOT {ADMITTED}"
            ),
            [],
            |row| row.get(0),
        )?;
        usize::try_from(pending).map_err(|_| corrupt(Column::Request))
    }

    /// Record a request verified against the invitation it redeems and claim
    /// that invitation, which must still be open at `now`. Admission remains
    /// blocked until its owner verifies the recorded join code.
    pub(crate) fn record_access_request(
        &mut self,
        verified: &VerifiedAccessRequest,
        committer: DeviceKey,
        now: UnixSeconds,
    ) -> Result<(), StoreError> {
        let request = verified.request();
        let id = request.id();
        let encoded = request.encode();
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let existing: Option<Vec<u8>> = tx
            .query_row(
                "SELECT encoded FROM access_requests WHERE id = ?",
                params![id.as_bytes().as_slice()],
                |row| column(row, 0, Table::AccessRequests, Column::Encoded),
            )
            .optional()?;
        match existing {
            Some(existing) if existing == encoded => return Ok(()),
            Some(_) => {
                return Err(StoreError::Conflict(
                    crate::store::ConflictKind::AccessRequest,
                ))
            }
            None => {
                tx.execute(
                    "INSERT INTO access_requests (id, encoded) VALUES (?, ?)",
                    params![id.as_bytes().as_slice(), encoded],
                )?;
            }
        }
        let invitation = verified.invitation();
        match read_row(&tx, self.group_id, committer, invitation)? {
            Some(InvitationRow::Open(open)) if !open.invitation.is_expired(now) => {}
            _ => return Err(StoreError::Stale(crate::store::StaleState::Invitation)),
        }
        super::join_codes::record_code(&tx, verified.device(), &verified.join_code())?;
        // Every request waits until the owner verifies its join code.
        let until = now
            .checked_add(BOUND_INVITATION_LIFETIME)
            .ok_or(StoreError::Argument(crate::store::InvalidArgument::Time))?;
        let changed = tx.execute(
            "UPDATE invitations SET request = ?, device = ?, bound_until = ? WHERE id = ? AND request IS NULL",
            params![
                id.as_bytes().as_slice(),
                verified.device().as_bytes().as_slice(),
                Sql(until),
                invitation.as_bytes().as_slice()
            ],
        )?;
        if changed != 1 {
            return Err(StoreError::Stale(crate::store::StaleState::Invitation));
        }
        tx.commit()?;
        Ok(())
    }

    /// The owner-local policy of the invitation `request` redeemed.
    pub(crate) fn invitation_policy_for_request(
        &self,
        request: AccessRequestId,
    ) -> Result<Option<InvitationPolicy>, StoreError> {
        read_invitation_policy(&self.conn, request)
    }

    /// Keep a new open invitation with the seed of its address. At most
    /// `MAX_OPEN_INVITATIONS` rows exist, so the invitations that stopped
    /// answering end first, through `expire_invitations`.
    pub(crate) fn save_invitation(
        &mut self,
        invitation: &Invitation,
        seed: &InvitationSeed,
        policy: &InvitationPolicy,
        now: UnixSeconds,
    ) -> Result<(), StoreError> {
        if invitation.group() != self.group_id {
            return Err(StoreError::Refused(
                crate::store::AdmissionRefusal::ForeignVault,
            ));
        }
        if invitation.is_expired(now) {
            return Err(StoreError::Refused(
                crate::store::AdmissionRefusal::ExpiredInvitation,
            ));
        }
        let expires = invitation.expires_at();
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let count: u64 = tx.query_row("SELECT count(*) FROM invitations", [], |row| row.get(0))?;
        if count >= MAX_OPEN_INVITATIONS {
            return Err(StoreError::Full(crate::store::Queue::Invitations));
        }
        let text = invitation
            .encode()
            .map_err(|_| StoreError::Argument(crate::store::InvalidArgument::Encoding))?;
        tx.execute(
            "INSERT INTO invitations (id, secret, policy, seed, psk, expires)
             VALUES (?, ?, ?, ?, ?, ?)",
            params![
                invitation.id().as_bytes().as_slice(),
                text.as_str(),
                encode_membership(policy)?,
                seed.as_bytes().as_slice(),
                invitation.psk().as_bytes().as_slice(),
                Sql(expires)
            ],
        )?;
        tx.commit()?;
        Ok(())
    }
}

/// Whether a refused request's invitation leaves a marker.
#[derive(Clone, Copy)]
enum Marker {
    /// Its time ran out, which its joiner's own clock tells it.
    Unmarked,
    /// The owner ended it early, at this time.
    Until(UnixSeconds),
}

/// Refuse the unadmitted `request`: its invitation, queued approval
/// and record go together. An invitation ended early leaves its marker.
fn refuse(tx: &Transaction<'_>, request: &[u8], marker: Marker) -> Result<(), StoreError> {
    if let Marker::Until(now) = marker {
        mark_ended(tx, request, now)?;
    }
    super::join_codes::forget_refused(tx, request)?;
    tx.execute(
        "DELETE FROM invitations WHERE request = ?",
        params![request],
    )?;
    tx.execute(
        "DELETE FROM membership_requests WHERE kind = 0 AND id = ? AND receipt IS NULL",
        params![request],
    )?;
    tx.execute("DELETE FROM access_requests WHERE id = ?", params![request])?;
    advance_generation(tx)
}

/// Keep the marker of the invitation `request` claimed, which the owner
/// ended at `now`, until its joiner's own clock would tell it, while fewer
/// than `MAX_OPEN_INVITATIONS` markers are kept. A claiming joiner was
/// answered.
fn mark_ended(tx: &Transaction<'_>, request: &[u8], now: UnixSeconds) -> Result<(), StoreError> {
    let Some(expires) = tx
        .query_row(
            "SELECT expires FROM invitations WHERE request = ?",
            params![request],
            |row| column::<Sql<UnixSeconds>>(row, 0, Table::Invitations, Column::Expires),
        )
        .optional()?
    else {
        return Ok(());
    };
    let Sql(expires) = expires;
    let until = invitation_answers_until(expires, JoinerContact::Answered)?;
    if until <= now {
        return Ok(());
    }
    tx.execute(
        "INSERT INTO ended_invitations (id, seed, psk, request, until)
         SELECT id, seed, psk, request, ? FROM invitations
         WHERE request = ? AND (SELECT count(*) FROM ended_invitations WHERE until > ?) < ?",
        params![Sql(until), request, Sql(now), MAX_OPEN_INVITATIONS],
    )?;
    Ok(())
}

/// An admitted device outside the roster left after joining; its invitation
/// has nothing more to deliver.
pub(super) fn finish_departed_invitations(
    tx: &Transaction<'_>,
    roster: &[DeviceKey],
) -> Result<(), StoreError> {
    let devices = {
        let mut query = tx.prepare(&format!(
            "SELECT i.device FROM invitations i WHERE i.request IS NOT NULL AND {ADMITTED}"
        ))?;
        let rows = query.query_map([], |row| {
            column::<Vec<u8>>(row, 0, Table::Invitations, Column::Device)
        })?;
        rows.collect::<Result<Vec<_>, _>>()?
    };
    for device in devices {
        if !roster
            .iter()
            .any(|member| member.as_bytes().as_slice() == device.as_slice())
        {
            tx.execute("DELETE FROM invitations WHERE device = ?", params![device])?;
        }
    }
    Ok(())
}

pub(super) fn read_invitation_policy(
    conn: &Connection,
    request: AccessRequestId,
) -> Result<Option<InvitationPolicy>, StoreError> {
    let bytes: Option<Option<Vec<u8>>> = conn
        .query_row(
            "SELECT CASE WHEN typeof(policy)='blob' AND length(policy)<=256 THEN policy ELSE NULL END FROM invitations WHERE request = ?",
            params![request.as_bytes().as_slice()],
            |row| column(row, 0, Table::Invitations, Column::Policy),
        )
        .optional()?;
    bytes
        .map(|bytes| {
            let bytes = bytes.ok_or_else(|| corrupt(Column::Policy))?;
            borsh::from_slice(&bytes).map_err(|_| corrupt(Column::Policy))
        })
        .transpose()
}
