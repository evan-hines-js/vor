//! Sync pacing between members, held in the engine's memory at both ends.
//! Every pace window is decided here: the rest after a Sync, each member's
//! window, and the responder's hold.
//!
//! A vault's [`Pace`] follows how many devices it holds: a vault of up to
//! 32 devices paces at 5 to 10 seconds, and a fuller one longer, so that its
//! other members pulling once per shortest window ask a hosted service for
//! no more introductions than a full vault does at
//! [`FULL_SHORTEST_SECONDS`], the rate each service's introduction points
//! pass on.
//!
//! A caller dials each member at most once per pace window, drawn afresh
//! for each dial, uniformly in whole seconds across its vault's pace. It
//! dials early only on membership progress it can be
//! sure of: it is not the owner, and its own epoch rose since that dial, as
//! after a meeting that caught it up. Once a Sync ends, the next one rests a
//! freshly drawn window before it dials any member.
//!
//! A responder accepts at most one connection per member per shortest
//! window of its vault ([`Pace::held`]), from the last one it accepted:
//! every caller window is at least that long, and starts at the dial,
//! before the acceptance. A caller that counts fewer devices than the
//! responder, for the moment a membership change takes to reach both, may
//! dial inside the responder's longer hold; that costs one refused
//! connection, as a restart does, and progress still opens it early. Inside
//! it the responder accepts a connection only when it shows membership
//! progress: its own epoch rose since it last accepted that member, or the
//! member's epoch, as far as the responder can meet it, rose above every
//! epoch it met the member at. Epochs only rise through the owner's commits,
//! so progress grants at most two early connections per commit, and every
//! early dial a caller makes is one the responder accepts: a lagging member
//! catching up is never held. A refused connection gets no reply and counts
//! for nothing; the caller dials again at its next window.
//!
//! A restart of either end forgets its windows, which costs at most one
//! refused connection, or one early one, per member.
use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};
use vor_core::EpochId;
use vor_ids::DeviceKey;

/// The shortest window of a vault of [`vor_crypto::MAX_MEMBERS`] devices:
/// every other member of it pulling once per this many seconds is the most
/// introductions a hosted service passes on.
pub const FULL_SHORTEST_SECONDS: u64 = 25;
/// The shortest window of any vault, however few devices it holds.
pub const FLOOR_SECONDS: u64 = 5;
/// How much longer a vault's longest window is than its shortest.
pub const SPREAD_SECONDS: u64 = 5;

/// The pace windows of a vault of a given number of devices.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Pace {
    shortest: u64,
}

impl Pace {
    /// The pace of a vault of `devices` devices: its shortest window keeps
    /// the introductions its other members ask for within a full vault's.
    #[must_use]
    pub fn of(devices: usize) -> Self {
        let others = u64::try_from(devices.saturating_sub(1)).unwrap_or(u64::MAX);
        let most = vor_crypto::MAX_MEMBERS as u64 - 1;
        let scaled = others.saturating_mul(FULL_SHORTEST_SECONDS).div_ceil(most);
        Self {
            shortest: scaled.max(FLOOR_SECONDS),
        }
    }

    #[must_use]
    pub fn shortest(self) -> Duration {
        Duration::from_secs(self.shortest)
    }

    #[must_use]
    pub fn longest(self) -> Duration {
        Duration::from_secs(self.shortest + SPREAD_SECONDS)
    }

    /// How long a responder holds a member after accepting its connection:
    /// the shortest window.
    #[must_use]
    pub fn held(self) -> Duration {
        self.shortest()
    }

    /// A window drawn uniformly, in whole seconds, from the shortest to the
    /// longest.
    ///
    /// # Errors
    /// Propagates jitter-window validation and provider entropy errors.
    pub fn draw(
        self,
        provider: &vor_crypto::Provider,
    ) -> Result<Duration, vor_crypto::CryptoError> {
        vor_crypto::provider::JitterWindow::between_seconds(
            self.shortest,
            self.shortest + SPREAD_SECONDS,
        )?
        .sample(provider)
        .map(Duration::from_secs)
    }
}

/// The epochs of one meeting, as the responder sees them.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Epochs {
    /// The responder's own epoch.
    pub local: EpochId,
    /// The epoch the caller's hello names.
    pub peer: EpochId,
}

impl Epochs {
    /// The caller's epoch as far as this responder can meet it: an owner
    /// ahead of this device counts only up to this device's own epoch.
    fn met(self) -> EpochId {
        self.peer.min(self.local)
    }
}

/// The last connection a responder accepted from one member: it holds the
/// member from `at`, short of `ends`, unless a meeting rises above `local`
/// or `met`, the highest own and met epochs of every connection accepted
/// from it.
#[derive(Clone, Copy, Debug)]
struct Accepted {
    at: Instant,
    ends: Instant,
    local: EpochId,
    met: EpochId,
}

/// A connection the responder refuses: the member's window is still open
/// and the meeting shows no progress.
#[derive(Debug, Eq, PartialEq)]
pub(crate) struct Paced;

/// The responder's record of each member's window.
#[derive(Debug, Default)]
pub(crate) struct Responder {
    accepted: BTreeMap<DeviceKey, Accepted>,
}

impl Responder {
    /// Accept a connection from `member` at `epochs` at `at`, holding it
    /// for `held` from now, or refuse it.
    pub(crate) fn accept(
        &mut self,
        member: DeviceKey,
        epochs: Epochs,
        at: Instant,
        held: Duration,
    ) -> Result<(), Paced> {
        let (mut local, mut met) = (epochs.local, epochs.met());
        if let Some(last) = self.accepted.get(&member) {
            let progress = local > last.local || met > last.met;
            if at >= last.at && at < last.ends && !progress {
                return Err(Paced);
            }
            local = local.max(last.local);
            met = met.max(last.met);
        }
        self.accepted.insert(
            member,
            Accepted {
                at,
                ends: at + held,
                local,
                met,
            },
        );
        Ok(())
    }
}

/// When the caller may next dial one member.
#[derive(Clone, Copy, Debug)]
struct Dialed {
    opens: Instant,
    /// This device's epoch at the dial.
    epoch: EpochId,
}

/// The windows this device opened as caller: the rest after its last Sync
/// ended, and the window of each member it dialed.
#[derive(Debug, Default)]
pub(crate) struct Caller {
    rest: Option<Instant>,
    dialed: BTreeMap<DeviceKey, Dialed>,
    /// The private fair traversal of the other members that every Sync
    /// goal draws its data peers from.
    selection: vor_overlay::Traversal<DeviceKey>,
    routes: BTreeMap<DeviceKey, Route>,
}

/// A successful endpoint gets one reuse before probing the newest permitted
/// address. Thus a roster change does not discard a working route, but an old
/// endpoint cannot become a permanent preference. Every choice spends a round.
#[derive(Debug)]
enum Route {
    AdvanceAfter(vor_ids::OnionAddress),
    ReuseOnce(vor_ids::OnionAddress),
    ProbeNewest {
        reachable: vor_ids::OnionAddress,
        newest: vor_ids::OnionAddress,
    },
}

impl Caller {
    fn reserve(
        &mut self,
        member: DeviceKey,
        epoch: EpochId,
        owner: bool,
        at: Instant,
        window: Duration,
    ) -> Result<(), Instant> {
        if let Some(opens) = self.opens(member, epoch, owner, at) {
            return Err(opens);
        }
        self.ended(at, window);
        self.dialing(member, epoch, at, window);
        Ok(())
    }

    /// A Sync ended at `at`: the next one rests `window` first.
    fn ended(&mut self, at: Instant, window: Duration) {
        self.rest = Some(at + window);
    }

    /// The later of the rest and `window`, or `None` once both are over at
    /// `at`.
    fn rested(&self, window: Option<Instant>, at: Instant) -> Option<Instant> {
        self.rest
            .into_iter()
            .chain(window)
            .max()
            .filter(|opens| *opens > at)
    }

    /// A first message to `member` is about to leave at `epoch`; the next
    /// waits `window` from `at`.
    fn dialing(&mut self, member: DeviceKey, epoch: EpochId, at: Instant, window: Duration) {
        let opens = at + window;
        let entry = self.dialed.entry(member).or_insert(Dialed { opens, epoch });
        *entry = Dialed {
            opens: entry.opens.max(opens),
            epoch,
        };
    }

    /// When `member` may next be dialed by this device at `epoch`; `None`
    /// when it may be now. `owner` is whether this device is the owner.
    fn opens(
        &self,
        member: DeviceKey,
        epoch: EpochId,
        owner: bool,
        at: Instant,
    ) -> Option<Instant> {
        let window = self.dialed.get(&member).and_then(|dialed| {
            let progress = !owner && epoch > dialed.epoch;
            (!progress && at < dialed.opens).then_some(dialed.opens)
        });
        self.rested(window, at)
    }

    /// When this device may dial every one of `members`: the latest of the
    /// rest and their windows, or `None` when it may at `at`.
    fn opens_all(
        &self,
        members: &[DeviceKey],
        epoch: EpochId,
        owner: bool,
        at: Instant,
    ) -> Option<Instant> {
        let latest = members
            .iter()
            .filter_map(|member| self.opens(*member, epoch, owner, at))
            .max();
        self.rested(latest, at)
    }
}

/// This device's windows, as responder and as caller.
#[derive(Debug, Default)]
pub(crate) struct Windows {
    pub responder: Responder,
    pub caller: Caller,
}

/// What the caller's pacing reads of the engine.
struct PacingView {
    local: DeviceKey,
    epoch: EpochId,
    owner: bool,
    /// The current members other than this device.
    others: Vec<DeviceKey>,
    /// The vault's pace, from how many devices it holds.
    pace: Pace,
}

/// One reserved endpoint attempt. Its constructor and budget belong to the
/// vault; consuming it opens one endpoint, with no same-round fallback race.
pub struct PullAttempt {
    contact: vor_crypto::device::Contact,
    discovery: vor_crypto::onion::DiscoverySecret,
}
impl PullAttempt {
    #[must_use]
    pub fn into_parts(
        self,
    ) -> (
        vor_crypto::device::Contact,
        vor_crypto::onion::DiscoverySecret,
    ) {
        (self.contact, self.discovery)
    }
}
pub enum PullReservation {
    WaitUntil(Instant),
    Departed,
    Ready(PullAttempt),
}

impl crate::Vault {
    /// The next step of a Sync's `goal` over the current roster: the
    /// committer first when this device is not the committer, then the
    /// private shuffled traversal of the other members. Pending work never
    /// changes the schedule: stale membership is not necessarily known
    /// locally.
    ///
    /// # Errors
    /// Propagates access, refresh, and peer-shuffle errors. Returns `Invalid`
    /// if the current roster does not contain its committer.
    pub fn next_pull_step(
        &mut self,
        goal: vor_overlay::Goal<DeviceKey>,
    ) -> Result<vor_overlay::Step<DeviceKey>, crate::VaultError> {
        let view = self.pacing_view()?;
        if !view.owner {
            // Refresh is exchange-triggered, never an independent network timer.
            self.refresh_keys()?;
        }
        let roster = vor_overlay::PeerSet::new(view.local, view.others)
            .with_authority(self.session.committer())
            .map_err(|vor_overlay::MissingAuthority| crate::VaultError::Invalid)?;
        let provider = self.session.provider();
        goal.next_with(&roster, &mut self.pacing.caller.selection, |peers| {
            provider.shuffle_peers(peers)
        })
        .map_err(Into::into)
    }

    /// Reserve before touching Tor, including attempts whose descriptor lookup
    /// fails. The caller holds its engine mutex for this whole operation.
    ///
    /// # Errors
    /// Propagates access, contact derivation, and pacing entropy errors.
    /// A departed peer or an active pacing window is a successful reservation
    /// outcome, not an error.
    pub fn reserve_pull(
        &mut self,
        member: DeviceKey,
        at: Instant,
    ) -> Result<PullReservation, crate::VaultError> {
        let view = self.pacing_view()?;
        if !view.others.contains(&member) {
            return Ok(PullReservation::Departed);
        }
        if let Some(opens) = self.pacing.caller.opens(member, view.epoch, view.owner, at) {
            return Ok(PullReservation::WaitUntil(opens));
        }
        let candidates = self.access()?.dial_candidates(member)?;
        let previous = self.pacing.caller.routes.get(&member);
        let Some((first, rest)) = candidates.split_first() else {
            return Ok(PullReservation::Departed);
        };
        let reusable = match previous {
            Some(Route::ReuseOnce(address)) => Some(*address),
            Some(Route::ProbeNewest { reachable, newest }) if *newest != first.address() => {
                // The last exchange taught us a new generation. Keep the
                // endpoint that just answered for this first round at it.
                Some(*reachable)
            }
            _ => None,
        };
        let contact = if let Some(address) = reusable {
            candidates
                .iter()
                .find(|contact| contact.address() == address)
                .unwrap_or(first)
        } else {
            match previous {
                Some(Route::AdvanceAfter(address)) => candidates
                    .iter()
                    .position(|contact| contact.address() == *address)
                    .and_then(|index| rest.get(index))
                    .unwrap_or(first),
                _ => first,
            }
        }
        .clone();
        let next = if reusable == Some(contact.address()) {
            Route::ProbeNewest {
                reachable: contact.address(),
                newest: first.address(),
            }
        } else {
            Route::AdvanceAfter(contact.address())
        };
        let discovery = self.discovery_secret().clone();
        let window = view.pace.draw(self.session.provider())?;
        if let Err(opens) = self
            .pacing
            .caller
            .reserve(member, view.epoch, view.owner, at, window)
        {
            return Ok(PullReservation::WaitUntil(opens));
        }
        self.pacing
            .caller
            .routes
            .retain(|key, _| view.others.contains(key));
        self.pacing.caller.routes.insert(member, next);
        Ok(PullReservation::Ready(PullAttempt { contact, discovery }))
    }

    /// Opening the onion makes it reusable even if the application refuses
    /// the exchange. A late result cannot replace a different reserved route.
    /// Reuse is bounded: the following round probes the newest candidate.
    pub fn pull_connected(&mut self, member: DeviceKey, address: vor_ids::OnionAddress) {
        if let Some(route @ Route::AdvanceAfter(_)) = self.pacing.caller.routes.get_mut(&member) {
            if matches!(route, Route::AdvanceAfter(attempted) if *attempted == address) {
                *route = Route::ReuseOnce(address);
            }
        }
    }

    fn pacing_view(&self) -> Result<PacingView, crate::VaultError> {
        let local = self.device_id()?;
        let roster = self.session.roster();
        Ok(PacingView {
            local,
            epoch: self.epoch(),
            owner: self.access()?.role().is_committer(),
            others: roster.devices().filter(|device| *device != local).collect(),
            pace: Pace::of(roster.devices().len()),
        })
    }

    /// When this device may next dial `member`, past the rest after its last
    /// Sync and `member`'s own window; `None` when it may at `at`.
    pub(crate) fn pull_opens(
        &self,
        member: DeviceKey,
        at: Instant,
    ) -> Result<Option<Instant>, crate::VaultError> {
        let view = self.pacing_view()?;
        Ok(self.pacing.caller.opens(member, view.epoch, view.owner, at))
    }

    /// When the next Sync may dial every other current member: the latest
    /// of the rest and their windows, or `None` when it may at `at`.
    pub(crate) fn pull_window(&self, at: Instant) -> Result<Option<Instant>, crate::VaultError> {
        let view = self.pacing_view()?;
        Ok(self
            .pacing
            .caller
            .opens_all(&view.others, view.epoch, view.owner, at))
    }

    /// A Sync ended at `at`: the next one rests a freshly drawn window.
    pub(crate) fn pull_ended(&mut self, at: Instant) -> Result<(), crate::VaultError> {
        let window = self.pacing_view()?.pace.draw(self.session.provider())?;
        self.pacing.caller.ended(at, window);
        Ok(())
    }

    /// A first message to `member` is about to leave this device at `at`:
    /// the next waits a freshly drawn window.
    pub(crate) fn pull_dialing(
        &mut self,
        member: DeviceKey,
        at: Instant,
    ) -> Result<(), crate::VaultError> {
        let view = self.pacing_view()?;
        let window = view.pace.draw(self.session.provider())?;
        self.pacing.caller.dialing(member, view.epoch, at, window);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device(byte: u8) -> DeviceKey {
        vor_test_fixtures::clock::fixture_device(byte)
    }

    /// A full vault's hold, 25 seconds, which the window tests below count in.
    fn held() -> Duration {
        Pace::of(vor_crypto::MAX_MEMBERS).held()
    }

    fn accept(
        responder: &mut Responder,
        member: DeviceKey,
        (local, peer): (u64, u64),
        at: Instant,
    ) -> Result<(), Paced> {
        let (local, peer) = (EpochId::new(local), EpochId::new(peer));
        responder.accept(member, Epochs { local, peer }, at, held())
    }

    #[test]
    fn a_member_is_accepted_once_per_held_window() {
        let mut responder = Responder::default();
        let start = Instant::now();
        let member = device(1);
        assert_eq!(accept(&mut responder, member, (4, 4), start), Ok(()));
        for second in [0, 1, 24] {
            let at = start + Duration::from_secs(second);
            assert_eq!(accept(&mut responder, member, (4, 4), at), Err(Paced));
        }
        let at = start + held();
        assert_eq!(accept(&mut responder, member, (4, 4), at), Ok(()));
        // Another member has its own window.
        assert_eq!(accept(&mut responder, device(2), (4, 4), at), Ok(()));
    }

    #[test]
    fn a_member_catching_up_one_commit_per_meeting_is_never_held() {
        let mut responder = Responder::default();
        let start = Instant::now();
        let member = device(1);
        for epoch in 1..=6 {
            let at = start + Duration::from_secs(epoch);
            assert_eq!(accept(&mut responder, member, (6, epoch), at), Ok(()));
        }
        // Caught up, it meets as a peer at once, and is then paced.
        let at = start + Duration::from_secs(7);
        assert_eq!(accept(&mut responder, member, (6, 6), at), Err(Paced));
    }

    #[test]
    fn claiming_an_older_epoch_wins_no_early_connection() {
        let mut responder = Responder::default();
        let start = Instant::now();
        let member = device(1);
        assert_eq!(accept(&mut responder, member, (6, 6), start), Ok(()));
        for (second, claimed) in [(1, 2), (2, 5), (3, 6), (4, 0)] {
            let at = start + Duration::from_secs(second);
            assert_eq!(accept(&mut responder, member, (6, claimed), at), Err(Paced));
        }
        // A fresh window, then climbing back from a low claim, gains nothing.
        let at = start + held();
        assert_eq!(accept(&mut responder, member, (6, 0), at), Ok(()));
        let at = at + Duration::from_secs(1);
        assert_eq!(accept(&mut responder, member, (6, 1), at), Err(Paced));
    }

    #[test]
    fn an_owner_ahead_counts_only_up_to_this_device_s_epoch() {
        let mut responder = Responder::default();
        let start = Instant::now();
        let owner = device(1);
        assert_eq!(accept(&mut responder, owner, (3, 5), start), Ok(()));
        let at = start + Duration::from_secs(1);
        assert_eq!(accept(&mut responder, owner, (3, 9), at), Err(Paced));
        // This device applied a commit: progress.
        assert_eq!(accept(&mut responder, owner, (4, 9), at), Ok(()));
    }

    #[test]
    fn a_caller_waits_out_the_window_it_drew() {
        let mut caller = Caller::default();
        let start = Instant::now();
        let member = device(1);
        assert_eq!(caller.opens(member, EpochId::new(4), false, start), None);
        caller.dialing(member, EpochId::new(4), start, Duration::from_secs(31));
        let opens = start + Duration::from_secs(31);
        assert_eq!(
            caller.opens(member, EpochId::new(4), false, start),
            Some(opens)
        );
        assert_eq!(caller.opens(member, EpochId::new(4), false, opens), None);
        // Another member was never dialed.
        assert_eq!(caller.opens(device(2), EpochId::new(4), false, start), None);
    }

    #[test]
    fn drawn_windows_spread_across_the_bounds() {
        let provider = vor_crypto::Provider::default();
        for devices in [2, vor_crypto::MAX_MEMBERS] {
            let pace = Pace::of(devices);
            let drawn: std::collections::BTreeSet<_> = (0..200)
                .map(|_| pace.draw(&provider).unwrap().as_secs())
                .collect();
            let bounds = pace.shortest().as_secs()..=pace.longest().as_secs();
            assert_eq!(drawn, bounds.collect());
        }
    }

    #[test]
    fn a_vault_of_up_to_32_devices_paces_at_five_to_ten_seconds() {
        for devices in 1..=32 {
            let pace = Pace::of(devices);
            assert_eq!(pace.shortest(), Duration::from_secs(5), "{devices}");
            assert_eq!(pace.longest(), Duration::from_secs(10), "{devices}");
        }
        assert!(Pace::of(33).shortest() > Duration::from_secs(5));
    }

    #[test]
    fn a_full_vault_paces_from_the_introduction_limit() {
        let pace = Pace::of(vor_crypto::MAX_MEMBERS);
        assert_eq!(pace.shortest(), Duration::from_secs(FULL_SHORTEST_SECONDS));
        assert_eq!(
            pace.longest(),
            Duration::from_secs(FULL_SHORTEST_SECONDS + SPREAD_SECONDS)
        );
    }

    /// However many devices a vault holds, its other members pulling once
    /// per shortest window ask a hosted service for no more introductions
    /// than a full vault does at the full vault's window.
    #[test]
    fn no_vault_size_asks_for_more_introductions_than_a_full_vault() {
        let most = vor_crypto::MAX_MEMBERS as u64 - 1;
        for devices in 1..=vor_crypto::MAX_MEMBERS {
            let others = devices as u64 - 1;
            let shortest = Pace::of(devices).shortest().as_secs();
            assert!(
                others * FULL_SHORTEST_SECONDS <= shortest * most,
                "{devices}"
            );
        }
    }

    #[test]
    fn a_responder_holds_each_member_for_its_vault_s_shortest_window() {
        let start = Instant::now();
        let member = device(1);
        for devices in [2, vor_crypto::MAX_MEMBERS] {
            let held = Pace::of(devices).held();
            let mut responder = Responder::default();
            let epochs = Epochs {
                local: EpochId::new(4),
                peer: EpochId::new(4),
            };
            assert_eq!(responder.accept(member, epochs, start, held), Ok(()));
            let before = start + held.saturating_sub(Duration::from_secs(1));
            assert_eq!(responder.accept(member, epochs, before, held), Err(Paced));
            assert_eq!(responder.accept(member, epochs, start + held, held), Ok(()));
        }
    }

    /// Once a Sync ends, every member waits out the rest, one never dialed
    /// and one whose window already opened alike; a later window wins.
    #[test]
    fn a_caller_rests_its_drawn_window_after_a_sync_ends() {
        let mut caller = Caller::default();
        let start = Instant::now();
        let (dialed, fresh) = (device(1), device(2));
        caller.dialing(dialed, EpochId::new(4), start, Duration::from_secs(25));
        let ended = start + Duration::from_secs(26);
        assert_eq!(caller.opens(dialed, EpochId::new(4), false, ended), None);
        caller.ended(ended, Duration::from_secs(31));
        let rested = ended + Duration::from_secs(31);
        assert_eq!(
            caller.opens(dialed, EpochId::new(4), false, ended),
            Some(rested)
        );
        assert_eq!(
            caller.opens(fresh, EpochId::new(4), false, ended),
            Some(rested)
        );
        assert_eq!(
            caller.opens_all(&[dialed, fresh], EpochId::new(4), false, ended),
            Some(rested)
        );
        assert_eq!(
            caller.opens_all(&[], EpochId::new(4), false, ended),
            Some(rested)
        );
        // Progress opens a member's own window early, never the rest.
        assert_eq!(
            caller.opens(dialed, EpochId::new(5), false, ended),
            Some(rested)
        );
        assert_eq!(caller.opens_all(&[], EpochId::new(4), false, rested), None);
        caller.dialing(fresh, EpochId::new(4), rested, Duration::from_secs(35));
        let later = rested + Duration::from_secs(35);
        assert_eq!(
            caller.opens_all(&[dialed, fresh], EpochId::new(4), false, rested),
            Some(later)
        );
        assert_eq!(caller.opens(dialed, EpochId::new(4), false, rested), None);
    }

    #[test]
    fn a_caller_dials_early_only_on_progress_the_responder_accepts() {
        let start = Instant::now();
        let member = device(1);
        let mut caller = Caller::default();
        caller.dialing(member, EpochId::new(4), start, held());
        assert_eq!(caller.opens(member, EpochId::new(5), false, start), None);
        // The owner's own commits do not move a member it dials.
        assert!(caller.opens(member, EpochId::new(5), true, start).is_some());
        // Whatever the responder recorded, a caller's early dial is accepted.
        let mut responder = Responder::default();
        assert_eq!(accept(&mut responder, member, (5, 4), start), Ok(()));
        let at = start + Duration::from_secs(1);
        assert_eq!(accept(&mut responder, member, (5, 5), at), Ok(()));
    }
}

#[cfg(all(test, vor_loom))]
mod loom_models {
    use super::*;
    use loom::sync::{Arc, Mutex};

    #[test]
    fn concurrent_rounds_share_one_attempt_window() {
        loom::model(|| {
            let caller = Arc::new(Mutex::new(Caller::default()));
            let now = Instant::now();
            let jobs: Vec<_> = (1..=2)
                .map(|id| {
                    let caller = caller.clone();
                    loom::thread::spawn(move || {
                        caller
                            .lock()
                            .unwrap()
                            .reserve(
                                vor_test_fixtures::clock::fixture_device(id),
                                EpochId::new(1),
                                false,
                                now,
                                Duration::from_secs(30),
                            )
                            .is_ok()
                    })
                })
                .collect();
            let granted = jobs
                .into_iter()
                .map(|job| job.join().unwrap())
                .filter(|granted| *granted)
                .count();
            assert_eq!(granted, 1, "a second goal cannot bypass the vault budget");
        });
    }

    /// Even if two goals each attempt two peers at once, their four attempts
    /// cannot create extra circuits in one physical window.
    #[test]
    fn concurrent_two_attempt_goals_share_the_same_physical_window() {
        loom::model(|| {
            let caller = Arc::new(Mutex::new(Caller::default()));
            let now = Instant::now();
            let jobs: Vec<_> = (0..2)
                .map(|goal| {
                    let caller = caller.clone();
                    loom::thread::spawn(move || {
                        let mut granted = 0;
                        for attempt in 1..=2 {
                            let peer = vor_test_fixtures::clock::fixture_device(goal * 2 + attempt);
                            // This is the production Caller::reserve operation,
                            // under the same serialized vault-access contract.
                            // Every attempt is stressed at this same instant.
                            // The real driver waits on WaitUntil; no such
                            // waiting can make more permits available in this
                            // window.
                            granted += usize::from(
                                caller
                                    .lock()
                                    .unwrap()
                                    .reserve(
                                        peer,
                                        EpochId::new(1),
                                        false,
                                        now,
                                        Duration::from_secs(30),
                                    )
                                    .is_ok(),
                            );
                        }
                        granted
                    })
                })
                .collect();
            let granted: usize = jobs.into_iter().map(|job| job.join().unwrap()).sum();
            assert_eq!(
                granted, 1,
                "logical fanout cannot multiply the physical budget"
            );
        });
    }

    /// The goal survives in the old future, but cannot authorize work in
    /// the replacement lifetime. A late completion cannot pace that lifetime.
    #[test]
    fn a_reopened_session_rejects_old_goal_attempts_and_completion() {
        use crate::lifetime::Lifetime;
        struct Active {
            lifetime: Lifetime,
            caller: Caller,
        }
        let mut model = loom::model::Builder::new();
        model.preemption_bound = Some(3);
        model.check(|| {
            let active = Arc::new(Mutex::new(Active {
                lifetime: Lifetime::new(),
                caller: Caller::default(),
            }));
            let lease = active.lock().unwrap().lifetime.lease();
            let old = lease.clone();
            let now = Instant::now();
            let worker = {
                let active = active.clone();
                loom::thread::spawn(move || {
                    for attempt in 1..=2 {
                        let peer = vor_test_fixtures::clock::fixture_device(attempt);
                        {
                            let mut active = active.lock().unwrap();
                            // Same lifetime check that engine_for performs
                            // before reserve_pull can access the caller.
                            if active.lifetime.grants(&lease) {
                                let _ = active.caller.reserve(
                                    peer,
                                    EpochId::new(1),
                                    false,
                                    now,
                                    Duration::from_secs(30),
                                );
                            }
                        }
                        loom::thread::yield_now();
                        {
                            let mut active = active.lock().unwrap();
                            // Same check as LocalVault::pull_ended: completion
                            // must not extend the replacement session's rest.
                            if active.lifetime.grants(&lease) {
                                active.caller.ended(now, Duration::from_secs(30));
                            }
                        }
                    }
                })
            };
            *active.lock().unwrap() = Active {
                lifetime: Lifetime::new(),
                caller: Caller::default(),
            };
            worker.join().unwrap();
            let active = active.lock().unwrap();
            assert!(!active.lifetime.grants(&old));
            assert!(
                active.caller.rest.is_none(),
                "old work modified the replacement pacer"
            );
            assert!(
                active.caller.dialed.is_empty(),
                "an old goal authorized a new-lifetime dial"
            );
        });
    }
}
