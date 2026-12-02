use crate::PeerSet;

/// A structurally valid roster with its designated authority. This does not
/// replace authentication: the vault adapter supplies and revalidates it.
pub struct AuthoritySet<P> {
    pub(crate) peers: PeerSet<P>,
    pub(crate) authority: Role<P>,
}

pub(crate) enum Role<P> {
    Local,
    Remote(P),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MissingAuthority;

impl<P: Ord> PeerSet<P> {
    /// Bind this roster to its designated authority.
    ///
    /// # Errors
    /// Returns [`MissingAuthority`] if the authority is neither the local
    /// device nor one of the other members.
    pub fn with_authority(self, authority: P) -> Result<AuthoritySet<P>, MissingAuthority> {
        let role = if authority == self.local {
            Role::Local
        } else if self.others.contains(&authority) {
            Role::Remote(authority)
        } else {
            return Err(MissingAuthority);
        };
        Ok(AuthoritySet {
            peers: self,
            authority: role,
        })
    }
}
