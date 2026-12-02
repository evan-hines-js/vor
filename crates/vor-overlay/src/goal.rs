//! One Sync's goal: completed exchanges with [`PEERS`] distinct peers, or
//! with every other member when there are fewer, in at most [`ATTEMPTS`]
//! attempts. A member that is not the authority tries the authority first
//! in every goal, and the authority counts as one of the peers. The other
//! peers come from the private fair traversal, one attempt at a time, each
//! peer at most once per goal.
//! Selection is not authorization: the vault must still issue a paced
//! permit for every attempt.
use crate::{authority::Role, AuthoritySet, Traversal};
use std::collections::BTreeSet;

/// How many distinct peers a complete Sync exchanged with.
pub const PEERS: usize = 2;

/// How many peers one goal tries at most: its [`PEERS`] and one that does
/// not answer. A goal that tried more would keep a member from the
/// authority for minutes while new members' addresses come up, and the
/// next goal starts at the authority again.
pub const ATTEMPTS: usize = PEERS + 1;

/// A Sync between attempts. Choosing the next peer consumes it, so a goal
/// holds at most one attempt at a time.
///
/// ```compile_fail
/// let goal = vor_overlay::Goal::<u8>::default();
/// let duplicate = goal.clone();
/// ```
#[derive(Debug)]
pub struct Goal<P> {
    tried: BTreeSet<P>,
    completed: BTreeSet<P>,
}

/// The one peer a goal is dialing. It holds the goal until the attempt
/// ends; dropping it ends the goal.
#[derive(Debug)]
pub struct Attempt<P> {
    peer: P,
    goal: Goal<P>,
}

/// What a goal does next.
#[derive(Debug)]
pub enum Step<P> {
    Dial(Attempt<P>),
    /// Exchanges completed with [`PEERS`] distinct peers, or with every
    /// other member.
    Complete,
    /// Every other member, or [`ATTEMPTS`] of them, was tried before the
    /// goal completed.
    Exhausted,
}

/// How an attempt ended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Exchange {
    Completed,
    Failed,
}

impl<P> Default for Goal<P> {
    fn default() -> Self {
        Self {
            tried: BTreeSet::new(),
            completed: BTreeSet::new(),
        }
    }
}

impl<P: Ord + Clone> Goal<P> {
    /// The goal's next step over the current `roster`, drawing data peers
    /// from `data` in the order `shuffle` draws when a traversal starts.
    ///
    /// # Errors
    /// Returns the shuffle's error if selecting a data peer needs a new
    /// traversal and its order cannot be drawn.
    pub fn next_with<E>(
        mut self,
        roster: &AuthoritySet<P>,
        data: &mut Traversal<P>,
        shuffle: impl FnOnce(&mut [P]) -> Result<(), E>,
    ) -> Result<Step<P>, E> {
        let others = &roster.peers.others;
        if !self.completed.is_empty() && self.completed.len() >= others.len().min(PEERS) {
            return Ok(Step::Complete);
        }
        if self.tried.len() >= ATTEMPTS || others.iter().all(|peer| self.tried.contains(peer)) {
            return Ok(Step::Exhausted);
        }
        let peer = match &roster.authority {
            Role::Remote(authority) if !self.tried.contains(authority) => Some(authority.clone()),
            Role::Remote(authority) if others.len() > 1 => {
                let mut peers = roster.peers.clone();
                peers.others.remove(authority);
                data.next_with(&peers, &self.tried, shuffle)?
            }
            Role::Remote(_) | Role::Local => data.next_with(&roster.peers, &self.tried, shuffle)?,
        };
        Ok(match peer {
            Some(peer) => {
                self.tried.insert(peer.clone());
                Step::Dial(Attempt { peer, goal: self })
            }
            None => Step::Exhausted,
        })
    }
}

impl<P: Ord> Attempt<P> {
    #[must_use]
    pub fn peer(&self) -> &P {
        &self.peer
    }

    /// The attempt ended, its exchange `exchange`: the goal continues.
    #[must_use]
    pub fn finished(self, exchange: Exchange) -> Goal<P> {
        let Self { peer, mut goal } = self;
        if exchange == Exchange::Completed {
            goal.completed.insert(peer);
        }
        goal
    }
}
