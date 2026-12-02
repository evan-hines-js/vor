use crate::authority::{holds_role, Committer};
use crate::store::vault::CommitSource;
use crate::VaultAccess;
use vor_crypto::{GroupSession, MembershipCommit};

pub(crate) enum StagedMembership<'a> {
    Member(MemberStage<'a>),
    Committer(CommitterStage<'a>),
}
pub(crate) struct MemberStage<'a> {
    session: GroupSession,
    commit: &'a MembershipCommit,
}
pub(crate) struct CommitterStage<'a> {
    session: GroupSession,
    source: CommitSource<'a>,
}
impl<'a> StagedMembership<'a> {
    /// A received `commit`, staged in `session`: the committer's when the
    /// commit leaves this device the committer, as one naming it does.
    pub(crate) fn received(session: GroupSession, commit: &'a MembershipCommit) -> Self {
        if holds_role(&session) {
            Self::Committer(CommitterStage {
                session,
                source: CommitSource::Received(commit),
            })
        } else {
            Self::Member(MemberStage { session, commit })
        }
    }
    /// The committer's own commit from `source`, staged in `session`, under
    /// its role.
    pub(crate) fn committer(
        _role: &Committer<VaultAccess<'_>>,
        session: GroupSession,
        source: CommitSource<'a>,
    ) -> Self {
        Self::Committer(CommitterStage { session, source })
    }
    pub(crate) fn session(&self) -> &GroupSession {
        match self {
            Self::Member(stage) => &stage.session,
            Self::Committer(stage) => &stage.session,
        }
    }
    pub(crate) fn into_session(self) -> GroupSession {
        match self {
            Self::Member(stage) => stage.session,
            Self::Committer(stage) => stage.session,
        }
    }
}
impl MemberStage<'_> {
    pub(crate) fn commit(&self) -> &MembershipCommit {
        self.commit
    }
}
impl CommitterStage<'_> {
    pub(crate) fn source(&self) -> CommitSource<'_> {
        self.source
    }
}
