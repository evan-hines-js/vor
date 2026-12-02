use std::collections::BTreeSet;

/// Shape-checked local roster input, NOT proof of authorization. The adapter
/// must obtain it from the vault and reauthorize before every network attempt.
/// The roster's size is bounded where the vault decodes it
/// (`vor_crypto::MAX_MEMBERS`).
#[derive(Clone, Debug)]
pub struct PeerSet<P> {
    pub(crate) local: P,
    pub(crate) others: BTreeSet<P>,
}

impl<P: Ord> PeerSet<P> {
    #[must_use]
    pub fn new(local: P, members: impl IntoIterator<Item = P>) -> Self {
        let others = members
            .into_iter()
            .filter(|member| *member != local)
            .collect();
        Self { local, others }
    }
}

/// A private fair traversal. Additions wait for the next traversal; removals
/// disappear immediately. Input refreshes cannot reset progress or starve an
/// existing member. No remote caller can supply a preferred traversal order.
#[derive(Debug)]
pub struct Traversal<P> {
    state: State<P>,
}

#[derive(Debug)]
enum State<P> {
    Empty,
    Walking { local: P, remaining: Vec<P> },
}

impl<P> Default for Traversal<P> {
    fn default() -> Self {
        Self {
            state: State::Empty,
        }
    }
}

impl<P: Ord + Clone> Traversal<P> {
    /// The next peer of `peers` outside `excluded`. Excluded peers keep
    /// their turn in this traversal. Once no peer outside `excluded`
    /// remains, a new traversal starts in the order `shuffle` draws from a
    /// fallible named entropy source; a failed shuffle installs no order.
    ///
    /// # Errors
    /// Returns the shuffle's error if a new traversal cannot be drawn.
    pub fn next_with<E>(
        &mut self,
        peers: &PeerSet<P>,
        excluded: &BTreeSet<P>,
        shuffle: impl FnOnce(&mut [P]) -> Result<(), E>,
    ) -> Result<Option<P>, E> {
        if let State::Walking { local, remaining } = &mut self.state {
            if *local == peers.local {
                remaining.retain(|peer| peers.others.contains(peer));
                if let Some(peer) = take_last_outside(remaining, excluded) {
                    return Ok(Some(peer));
                }
            }
        }
        let mut remaining: Vec<_> = peers.others.iter().cloned().collect();
        shuffle(&mut remaining)?;
        let next = take_last_outside(&mut remaining, excluded);
        self.state = State::Walking {
            local: peers.local.clone(),
            remaining,
        };
        Ok(next)
    }
}

/// Remove and return the last of `remaining` outside `excluded`.
fn take_last_outside<P: Ord>(remaining: &mut Vec<P>, excluded: &BTreeSet<P>) -> Option<P> {
    let index = remaining
        .iter()
        .rposition(|peer| !excluded.contains(peer))?;
    Some(remaining.remove(index))
}
