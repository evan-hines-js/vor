//! Shared vault and transport test fixtures. Address generation stays canonical
//! across the application, protocol, and simulation contracts.

use std::path::Path;
use std::sync::{Arc, OnceLock};

use openmls_chacha::rand_core::SeedableRng as _;
use openmls_rust_crypto::RustCrypto;
use vor_crypto::{GroupSession, Identity, Provider};
use vor_ids::GroupId;
use vor_keys::MasterKey;
use vor_sim::{Clock, Seed};

pub mod at_rest;
pub mod egress;
pub mod entry;
pub mod faults;

pub use vor_fs::TemporaryStorageDir;

/// A fresh directory suitable for placing a test vault database directly inside.
///
/// # Panics
/// If the temporary volume cannot create a vault storage directory.
#[must_use]
pub fn vault_directory() -> TemporaryStorageDir {
    TemporaryStorageDir::new_in(&std::env::temp_dir()).expect("temporary vault storage")
}

/// A mounted test stick whose mount point can disappear while a database
/// on it stays open. Windows permits moving a junction in that case.
///
/// # Panics
/// If the temporary filesystem cannot create the mount point.
#[must_use]
pub fn mounted_stick(root: &Path) -> std::path::PathBuf {
    let mounts = root.join("Volumes");
    std::fs::create_dir(&mounts).expect("mount directory");
    let stick = mounts.join("STICK");
    #[cfg(not(windows))]
    std::fs::create_dir(&stick).expect("test stick");
    #[cfg(windows)]
    {
        let target = root.join("volume-data");
        std::fs::create_dir(&target).expect("stick contents");
        let output = std::process::Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command",
                "$ErrorActionPreference = 'Stop'; New-Item -ItemType Junction -Path $env:VOR_TEST_MOUNT -Target $env:VOR_TEST_VOLUME | Out-Null"])
            .env("VOR_TEST_MOUNT", &stick)
            .env("VOR_TEST_VOLUME", &target)
            .output()
            .expect("create mount junction");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    stick
}

/// A moment for a test handshake outside every pace window: each call is
/// one held window of a full vault, the longest hold, after the previous
/// one, so a test that meets the same
/// devices again and again is never paced. The moments lie a
/// century past the process start, beyond any time a test runtime reaches,
/// so a window they open holds no connection a test runtime makes.
#[must_use]
pub fn unpaced_moment() -> std::time::Instant {
    const CENTURY: std::time::Duration = std::time::Duration::from_hours(100 * 365 * 24);
    static BASE: OnceLock<std::time::Instant> = OnceLock::new();
    static CALLS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let call = CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    *BASE.get_or_init(|| std::time::Instant::now() + CENTURY)
        + vor_vault::pacing::Pace::of(vor_crypto::MAX_MEMBERS)
            .held()
            .saturating_mul(u32::try_from(call).unwrap_or(u32::MAX))
}

/// The Unix time every test clock starts at.
pub const BASE_TIME: u64 = 1_700_000_000;

/// A controlled clock reading [`BASE_TIME`].
///
/// # Panics
/// If the fixed fixture timestamp is outside the supported time range.
#[must_use]
pub fn clock() -> Arc<Clock> {
    Arc::new(Clock::new(
        vor_core::UnixSeconds::new(BASE_TIME).expect("BASE_TIME is a valid time"),
    ))
}

/// A provider drawing entropy from `seed`'s stream `label` and reading time
/// from `clock`. Every component of a test takes its own label, so a seed
/// replays the whole test.
#[must_use]
pub fn provider(seed: u64, label: &str, clock: &Arc<Clock>) -> Provider {
    Provider::new(
        RustCrypto::with_rng(openmls_chacha::ChaCha20Rng::from_seed(
            Seed(seed).stream_seed(label),
        )),
        clock.clone(),
    )
}

/// Shared 32-byte master key for tests that need an opened
/// `EntryStore`. Argon2id derivation is intentionally expensive
/// (~1s per call), so we amortize across the process: one derive, every
/// test that doesn't care about *which* key reuses the same handle.
/// Tests that test wrong-key behavior derive their own with a different
/// passphrase.
///
/// # Panics
/// If the shared test master key cannot be derived.
#[must_use]
pub fn test_master_key() -> &'static MasterKey {
    static KEY: OnceLock<MasterKey> = OnceLock::new();
    KEY.get_or_init(|| {
        MasterKey::for_test(b"vor-test-fixtures-shared", b"vor-test-fixt-01")
            .expect("derive shared test master key")
    })
}

/// An extension's home in `directory`, a database of the vault's format
/// that holds only extension tables, under the shared test master key; each
/// `byte` names a different vault, so different bytes never open each
/// other's databases.
///
/// # Panics
/// When the directory or its database cannot be made.
#[must_use]
pub fn extension_home(
    directory: &std::path::Path,
    byte: u8,
) -> vor_vault::extension::ExtensionHome {
    vor_vault::extension::ExtensionHome::standalone_for_test(
        directory,
        test_master_key(),
        GroupId::from_bytes([byte; 32]),
    )
    .expect("an extension home in the directory")
}

/// `Arc<MasterKey>` flavored variant of `test_master_key`. The daemon
/// holds the master key as `Arc` for its lifetime (it re-seals the
/// session after every MLS state advance), so daemon-level test
/// fixtures need an owned `Arc` not a static reference. Each call
/// builds a fresh copy of the same key — `MasterKey` is
/// no longer `Clone` because each instance owns its own `mlock`'d
/// page, so we can't share the static `OnceLock` instance behind an
/// `Arc`.
///
/// # Panics
/// If the test master key cannot be derived.
#[must_use]
pub fn test_master_key_arc() -> std::sync::Arc<MasterKey> {
    std::sync::Arc::new(
        MasterKey::for_test(b"vor-test-fixtures-shared", b"vor-test-fixt-01")
            .expect("derive shared test master key"),
    )
}

/// A new device in vault `group`, its keys derived from the shared test key.
///
/// # Panics
/// If the test key cannot be derived or device identity creation fails.
#[must_use]
pub fn identity(group: GroupId, provider: Provider) -> Identity {
    Identity::for_vault(test_master_key(), group, provider).expect("identity")
}

/// The test homes' root: the shared test key, lent to derive vault
/// authority keys.
#[must_use]
pub fn authority_root() -> vor_keys::AuthorityRoot<'static> {
    test_master_key().authority_root()
}

/// A joined member's home root: its own, so it derives no test vault's
/// authority key, as a member's home in another person's vault never does.
#[must_use]
pub fn member_root() -> vor_keys::AuthorityRoot<'static> {
    member_home().authority_root()
}

fn member_home() -> &'static MasterKey {
    static KEY: OnceLock<MasterKey> = OnceLock::new();
    KEY.get_or_init(|| {
        MasterKey::for_test(b"vor-test-fixtures-member", b"vor-test-fixt-02")
            .expect("derive the member home's test key")
    })
}

/// The authority key of test vault `group`, derived from [`authority_root`].
#[must_use]
pub fn authority(group: GroupId) -> vor_crypto::approvals::AuthoritySigner {
    vor_crypto::approvals::AuthoritySigner::derive(authority_root(), group)
}

/// The test authority approves `asks` in `vault`, as its person does in
/// the secure window after a fresh proof: the vault's plan, signed with the
/// test authority key, taken in by the vault. Nothing to approve changes
/// nothing.
///
/// # Errors
/// Returns planning, signing, immediate-action, or approval-publication failures.
pub fn approve_in(
    vault: &mut vor_vault::Vault,
    asks: &[vor_vault::approve::Ask],
) -> Result<(), vor_vault::VaultError> {
    let Some(plan) = vault.plan(asks)? else {
        return vault.act_now();
    };
    let signed = plan.sign(
        &authority(vault.group_id()),
        &provider(0xA990, "approval", &clock()),
    )?;
    vault.publish(&signed)
}

/// A member's home, not the owner's, approves `asks` in `vault`: its root
/// derives another key than the vault's authority key, so whatever it
/// plans it cannot sign.
///
/// # Errors
/// Returns planning failures or the authority mismatch when signing a nonempty plan,
/// and propagates publication failures if signing succeeds.
pub fn approve_as_member(
    vault: &mut vor_vault::Vault,
    asks: &[vor_vault::approve::Ask],
) -> Result<(), vor_vault::VaultError> {
    let Some(plan) = vault.plan(asks)? else {
        return Ok(());
    };
    let member = vor_crypto::approvals::AuthoritySigner::derive(member_root(), vault.group_id());
    let signed = plan.sign(&member, &provider(0xA991, "member approval", &clock()))?;
    vault.publish(&signed)
}

/// This person compared `device`'s join code: the authority approves its
/// waiting join, or, with no join waiting for it, the code is marked
/// verified.
///
/// # Errors
/// Returns failures reading pending requests, approving the join, or recording verification.
pub fn verify_join(
    vault: &mut vor_vault::Vault,
    device: vor_ids::DeviceKey,
) -> Result<(), vor_vault::VaultError> {
    let waiting = vault
        .unapproved_requests()?
        .iter()
        .any(|(_, asked)| matches!(asked, vor_crypto::approvals::Asked::Join { admission, .. } if admission.device == device));
    if waiting {
        approve_in(vault, &[vor_vault::approve::Ask::Join(device)])
    } else {
        vault.access_mut()?.mark_verified(device)
    }
}

/// The test authority's approval of `action` in vault `group`.
///
/// # Panics
/// If the action cannot be approved without a next-generation grant.
#[must_use]
pub fn approve(
    group: GroupId,
    action: vor_crypto::approvals::Action,
) -> vor_crypto::approvals::Approval {
    authority(group)
        .approve(
            &vor_crypto::approvals::ApprovalRequest::new(group, action),
            None,
        )
        .expect("the authority approves")
}

/// The test authority's approval of removing current member `device`'s
/// stay from `session`'s vault. A reader's removal names the next
/// generation by the readers it leaves and a chain the fixture makes up
/// from the one before: a session test holds no data keys, and the
/// approval policy checks only that the commit carries what the approval
/// names.
///
/// # Panics
/// If `device` is not a removable current member or the removal approval is rejected.
#[must_use]
pub fn removal(
    session: &GroupSession,
    device: vor_ids::DeviceKey,
) -> vor_crypto::approvals::Approval {
    let group = session.group_id();
    let next = session
        .remaining_after(device)
        .expect("a current member")
        .map(|owed| vor_crypto::approvals::NextGeneration {
            chain: vor_core::keys::KeyChain::from_bytes(
                vor_ids::sign::HashDomain::DataKeyChain
                    .digest(&[owed.chain.as_bytes(), device.as_bytes()]),
            ),
            readers: vor_crypto::approvals::ReaderSet::of(
                owed.readers
                    .iter()
                    .map(|(device, keys)| (*device, keys))
                    .collect(),
            ),
        });
    authority(group)
        .approve(
            &vor_crypto::approvals::ApprovalRequest::new(
                group,
                session.removal_of(device).expect("a current member"),
            ),
            next,
        )
        .expect("the authority approves")
}

/// The committer `session`'s commit removing `device` under the test
/// authority's approval.
///
/// # Errors
/// Returns errors obtaining the committer capability or committing the approved removal.
///
/// # Panics
/// If the removal fixture cannot approve `device`; see [`removal`].
pub fn remove_member(
    session: &mut GroupSession,
    device: vor_ids::DeviceKey,
) -> Result<Vec<u8>, vor_crypto::CryptoError> {
    let approval = removal(session, device);
    session.as_committer_mut()?.remove_member(&approval)
}

/// The test authority's approval of admitting `request` at `access`.
#[must_use]
pub fn admission(
    request: &vor_crypto::pairing::VerifiedAccessRequest,
    access: vor_core::vault::MemberAccess,
) -> vor_crypto::approvals::Approval {
    approve(
        request.group(),
        vor_crypto::approvals::Action::Admit(vor_crypto::approvals::Admission::of(request, access)),
    )
}

/// The test authority's approval of `change` to `session`'s vault settings.
#[must_use]
pub fn settings(
    session: &GroupSession,
    change: vor_crypto::approvals::SettingsChange,
) -> vor_crypto::approvals::Approval {
    approve(
        session.group_id(),
        vor_crypto::approvals::Action::Settings {
            change,
            replaces: session.roster().settings_since(),
        },
    )
}

/// The test authority's approval naming `device` the committer of
/// `session`'s vault.
#[must_use]
pub fn committer(
    session: &GroupSession,
    device: vor_ids::DeviceKey,
) -> vor_crypto::approvals::Approval {
    approve(
        session.group_id(),
        vor_crypto::approvals::Action::Committer {
            device,
            replaces: session.roster().committer_since(),
        },
    )
}

/// Construct a group id from a single byte (every byte set to it).
/// Stable, deterministic, distinct across byte values.
#[must_use]
pub fn group(byte: u8) -> GroupId {
    GroupId::from_bytes([byte; 32])
}

/// A deterministic, valid onion address. These publicly known keys are only
/// for injected transports; never publish a service under them.
///
/// # Panics
/// If the deterministic signing key produces an invalid onion address.
#[must_use]
pub fn onion_address(byte: u8) -> vor_ids::OnionAddress {
    let key = ed25519_dalek::SigningKey::from_bytes(&[byte; 32])
        .verifying_key()
        .to_bytes();
    vor_ids::OnionAddress::try_from(key).expect("fixture keys are valid")
}

/// Build `n` `GroupSession`s that share one MLS group. Member 0 creates the
/// group and admits each other member in turn through the real admission
/// path: an invitation, a join attempt, the authority's verification and
/// add, and the joiner's acceptance of the signed grant. Every earlier
/// member applies each commit, so all end on epoch `n - 1`.
///
/// Member `i` draws entropy from `seed`'s stream `member-{i}`.
///
/// Panics on any MLS error: this fixture exists for tests where MLS
/// pairing is plumbing, not the subject under test.
///
/// # Panics
/// If `n` is zero or group creation, admission, or commit application fails.
#[must_use]
pub fn create_n_member_group(
    group_id: GroupId,
    n: usize,
    seed: u64,
    clock: &Arc<Clock>,
) -> Vec<GroupSession> {
    assert!(n >= 1, "group must have at least one member");
    let mut sessions = vec![GroupSession::create(
        identity(group_id, provider(seed, "member-0", clock)),
        test_master_key().authority_root(),
    )
    .expect("create")];
    for i in 1..n {
        let joined = admit_session(
            &mut sessions,
            vor_core::vault::MemberAccess::ReadWrite,
            provider(seed, &format!("member-{i}"), clock),
        );
        sessions.push(joined);
    }
    sessions
}

/// Admit a new device at `access` to the group whose authority is
/// `sessions[0]`; every other session applies the commit. See [`admit`].
///
/// # Panics
/// If `sessions` is empty, admission fails, or a member cannot apply the commit.
pub fn admit_session(
    sessions: &mut [GroupSession],
    access: vor_core::vault::MemberAccess,
    provider: Provider,
) -> GroupSession {
    let (owner, members) = sessions.split_first_mut().expect("an authority");
    let admitted = admit(owner, access, provider);
    for member in members {
        apply_commit(member, &admitted.commit).expect("members apply the commit");
    }
    admitted.session
}

/// A device `owner` admitted, and the commit that admitted it.
pub struct Admitted {
    pub session: GroupSession,
    pub commit: Vec<u8>,
}

/// Admit a new device at `access` to `owner`'s group, for tests below the
/// vault layer, through the real admission path: the committer's
/// invitation, a join attempt drawing from `provider`, verification against
/// that invitation, the authority's approval, the committer's add, and the
/// joiner's acceptance of the signed grant. Other members apply the
/// returned commit themselves.
pub fn admit(
    owner: &mut GroupSession,
    access: vor_core::vault::MemberAccess,
    provider: Provider,
) -> Admitted {
    admit_keyed(owner, access, test_master_key(), provider)
}

/// [`admit`] for a device whose keys `key` derives.
///
/// # Panics
/// If `owner` is not the committer, or invitation, admission, session staging,
/// generation carry, grant signing, or join acceptance fails.
pub fn admit_keyed(
    owner: &mut GroupSession,
    access: vor_core::vault::MemberAccess,
    key: &MasterKey,
    provider: Provider,
) -> Admitted {
    let invitation = owner
        .as_committer()
        .expect("the committer")
        .create_invitation(owner_address())
        .expect("owner issues an invitation");
    let attempt = vor_crypto::pairing::JoinAttempt::from_invitation(
        &invitation,
        vor_crypto::pairing::DispatchWindow::IMMEDIATE,
        key,
        provider,
    )
    .expect("join from invitation");
    let verified = owner
        .verify_access_request(attempt.request(), &invitation)
        .expect("a valid request");
    let approval = admission(&verified, access);
    let mut staged = GroupSession::load(
        test_master_key(),
        &owner.save_sealed(test_master_key()).expect("seal"),
        owner.provider().fresh_storage(),
    )
    .expect("stage");
    let outcome = staged
        .as_committer_mut()
        .expect("the committer")
        .add_access_request(&verified, &approval)
        .expect("add");
    *owner = staged;
    let commit = vor_crypto::MembershipCommit::decode(outcome.commit()).expect("a commit");
    // Below the vault layer the owner keeps no generation of its own: it
    // carries the one its join epoch starts.
    let carry = owner
        .carry_generation(
            &owner.start_address_generation().expect("a generation"),
            verified.device(),
        )
        .expect("carry");
    let transition = vor_crypto::membership::MembershipTransition::added(
        commit,
        outcome.welcome().clone(),
        carry,
    )
    .expect("transition");
    let grant = owner
        .as_committer()
        .expect("the committer")
        .sign_access_grant(attempt.request(), &transition)
        .expect("grant");
    Admitted {
        session: attempt.accept(&grant).expect("joiner accepts the grant").0,
        commit: outcome.commit().to_vec(),
    }
}

/// Apply membership commit `commit` to `session`, as every member does.
///
/// # Errors
/// Returns commit decoding or membership transition validation/application failures.
pub fn apply_commit(
    session: &mut GroupSession,
    commit: &[u8],
) -> Result<(), vor_crypto::CryptoError> {
    vor_crypto::MembershipCommit::decode(commit)?.apply(session)
}

/// A real membership commit of vault `group` leaving its first epoch: its
/// creator adds one device. Entropy comes from `seed`'s streams.
///
/// # Panics
/// If group creation, device admission, or commit decoding fails.
#[must_use]
pub fn membership_commit(group: GroupId, seed: u64) -> vor_crypto::MembershipCommit {
    let clock = clock();
    let mut owner = GroupSession::create(
        identity(group, provider(seed, "commit-owner", &clock)),
        test_master_key().authority_root(),
    )
    .expect("create");
    let added = admit(
        &mut owner,
        vor_core::vault::MemberAccess::ReadWrite,
        provider(seed, "commit-joiner", &clock),
    );
    vor_crypto::MembershipCommit::decode(&added.commit).expect("a decodable commit")
}

/// Explicitly reveal every directory revision for whole-state test assertions.
/// Production browsing has no bulk plaintext read API.
pub trait RevealAllForTest {
    /// Reveal all revisions visible through this vault access.
    ///
    /// # Errors
    /// Returns directory enumeration or revision decryption/read failures.
    fn reveal_all_for_test(
        &self,
    ) -> Result<Vec<vor_core::vault::EntryVersion>, vor_vault::VaultError>;
}
impl RevealAllForTest for vor_vault::VaultAccess<'_> {
    fn reveal_all_for_test(
        &self,
    ) -> Result<Vec<vor_core::vault::EntryVersion>, vor_vault::VaultError> {
        self.directory()?
            .iter()
            .flat_map(vor_vault::directory::DirectoryEntry::revisions)
            .map(|revision| self.reveal(revision))
            .collect()
    }
}

pub mod clock;
pub use clock::clock_signer;

/// The onion address test owners advertise in their invitations.
fn owner_address() -> vor_ids::OnionAddress {
    onion_address(250)
}

/// A join attempt from a real one-use invitation issued by `owner` under
/// `policy`. Invitations are the only way to request access.
///
/// # Panics
/// If the owner cannot issue the invitation or the join attempt cannot be created.
pub fn invited_attempt(
    owner: &mut vor_vault::Vault,
    policy: &vor_core::admission::InvitationPolicy,
    provider: vor_crypto::Provider,
) -> vor_crypto::pairing::JoinAttempt {
    let invitation = owner
        .create_invitation(policy)
        .expect("owner issues an invitation");
    vor_crypto::pairing::JoinAttempt::from_invitation(
        &invitation,
        vor_crypto::pairing::DispatchWindow::IMMEDIATE,
        test_master_key(),
        provider,
    )
    .expect("join from invitation")
}

/// A join attempt from an invitation for read and write access; see
/// [`invited_attempt`].
pub fn invitation_attempt(
    owner: &mut vor_vault::Vault,
    provider: vor_crypto::Provider,
) -> vor_crypto::pairing::JoinAttempt {
    invited_attempt(owner, &invitation_policy(), provider)
}

/// An invitation policy granting read and write access.
#[must_use]
pub fn invitation_policy() -> vor_core::admission::InvitationPolicy {
    policy(vor_core::vault::MemberAccess::ReadWrite)
}

/// An invitation policy granting `access`.
#[must_use]
pub fn policy(access: vor_core::vault::MemberAccess) -> vor_core::admission::InvitationPolicy {
    vor_core::admission::InvitationPolicy { access }
}

/// A new vault at `path` owned by a device of `group` drawing from `provider`.
///
/// # Panics
/// If the fixture key, identity, or vault cannot be created at `path`.
#[must_use]
pub fn owner_vault(path: &std::path::Path, group: GroupId, provider: Provider) -> vor_vault::Vault {
    vor_vault::Vault::create(
        path,
        test_master_key_arc(),
        identity(group, provider),
        authority_root(),
    )
    .expect("create the owner's vault")
}

/// One access poll from a joining device to `owner`, exactly as the gossip
/// adapter makes it: a Noise IK handshake to `owner_noise` carrying `hello`
/// under a fresh single-use key, the owner's answer on the invitation's
/// service, and `answer_access` for `submission`. `entropy` is the joiner's
/// key and handshake seed.
///
/// # Panics
/// If Noise initiation fails or the owner answers with a non-join connection.
///
/// # Errors
/// Returns errors responding on the invitation service or answering the access request.
pub fn join_poll(
    owner: &mut vor_vault::Vault,
    owner_contact: &vor_crypto::device::Contact,
    hello: &[u8],
    entropy: ([u8; 32], [u8; 32]),
    request: &vor_crypto::pairing::SignedAccessRequest,
) -> Result<vor_vault::pairing::AccessPoll, vor_vault::connection::PeerError> {
    use vor_crypto::noise;
    let invitation = request.invitation().id();
    let (first, _initiation) = noise::initiate(
        &noise::NoiseKey::from_secret(&entropy.0),
        owner_contact.noise(),
        owner_contact.responder(),
        hello,
        entropy.1,
    )
    .expect("noise initiate");
    let served = vor_vault::plan::Served::Invitation(invitation);
    let vor_vault::connection::Responded::Join { admission, .. } =
        owner.respond(&first, served, unpaced_moment())?
    else {
        panic!("a join hello arrives as a join")
    };
    owner.answer_access(&admission, request)
}

/// One access poll by `attempt` with `request`; see [`join_poll`].
///
/// # Panics
/// If joiner entropy is unavailable or the handshake violates [`join_poll`] assumptions.
///
/// # Errors
/// Returns the invitation handshake or access-request errors from [`join_poll`].
pub fn poll(
    owner: &mut vor_vault::Vault,
    attempt: &vor_crypto::pairing::JoinAttempt,
    request: &vor_crypto::pairing::SignedAccessRequest,
) -> Result<vor_vault::pairing::AccessPoll, vor_vault::connection::PeerError> {
    let entropy = (
        attempt.random_array().expect("joiner entropy"),
        attempt.random_array().expect("joiner entropy"),
    );
    join_poll(
        owner,
        attempt.coordinator(),
        &attempt.hello(),
        entropy,
        request,
    )
}

/// A test person compares the join code and approves, then the joiner polls
/// again. Use `poll` when testing an unapproved or malicious request.
///
/// # Panics
/// If the request differs from the attempt, the recorded code is absent or differs,
/// or polling violates the fixture handshake assumptions.
///
/// # Errors
/// Returns polling, verification lookup, or join-approval failures.
pub fn approve_and_poll(
    owner: &mut vor_vault::Vault,
    attempt: &vor_crypto::pairing::JoinAttempt,
    request: &vor_crypto::pairing::SignedAccessRequest,
) -> Result<vor_vault::pairing::AccessPoll, vor_vault::connection::PeerError> {
    let response = poll(owner, attempt, request)?;
    if !matches!(
        response,
        vor_vault::pairing::AccessPoll::AwaitingVerification
    ) {
        return Ok(response);
    }
    assert_eq!(request.encode(), attempt.request().encode());
    let verification = owner
        .access()?
        .join_verification(attempt.device_id())?
        .expect("recorded code");
    assert_eq!(verification.code, attempt.join_code());
    verify_join(owner, attempt.device_id())?;
    poll(owner, attempt, request)
}

/// One access poll by the joining local vault, exactly as its gossip
/// adapter makes it: its own first Noise message, the owner's answer on the
/// invitation's service, and `answer_access` for its pending request.
///
/// # Panics
/// If the lease has no immediately ready join, the response is not a join,
/// or recording the answer fails.
///
/// # Errors
/// Returns errors responding on the invitation service or answering the pending request.
pub fn local_poll(
    owner: &mut vor_vault::Vault,
    joining: &mut vor_vault::local::LocalVault,
    lease: &vor_vault::local::JoinLease,
) -> Result<vor_vault::pairing::AccessPoll, vor_vault::connection::PeerError> {
    let vor_vault::local::PollPlan::Ready(plan) =
        joining.pending_poll_for(lease).expect("a pending join")
    else {
        panic!("an immediate poll is ready")
    };
    let (request, first, _dialing) = plan.into_exchange();
    let served = vor_vault::plan::Served::Invitation(request.invitation().id());
    let vor_vault::connection::Responded::Join { admission, .. } =
        owner.respond(&first, served, unpaced_moment())?
    else {
        panic!("a join hello arrives as a join")
    };
    joining
        .answered_for(lease)
        .expect("the joiner records the owner's answer");
    owner.answer_access(&admission, &request)
}

/// Compare and approve a persisted joining device before polling for its grant.
///
/// # Panics
/// If the joining state or recorded device/code is absent, the codes differ,
/// or polling violates [`local_poll`] assumptions.
///
/// # Errors
/// Returns polling, invitation lookup, verification lookup, or join-approval failures.
pub fn approve_local(
    owner: &mut vor_vault::Vault,
    joining: &mut vor_vault::local::LocalVault,
    lease: &vor_vault::local::JoinLease,
) -> Result<vor_vault::pairing::AccessPoll, vor_vault::connection::PeerError> {
    let response = local_poll(owner, joining, lease)?;
    if !matches!(
        response,
        vor_vault::pairing::AccessPoll::AwaitingVerification
    ) {
        return Ok(response);
    }
    let view = joining.view();
    let pending = view.joining().expect("pending join");
    let held = owner
        .access()?
        .open_invitations()?
        .into_iter()
        .find(|i| i.id == pending.request().invitation().id())
        .and_then(|i| i.held)
        .expect("recorded joining device");
    assert_eq!(
        owner.access()?.join_verification(held)?.unwrap().code,
        pending.join_code().unwrap()
    );
    verify_join(owner, held)?;
    local_poll(owner, joining, lease)
}

/// The grant `owner` answers the access poll of `attempt`, made from one of
/// its invitations, with.
///
/// # Panics
/// If approval or polling fails, fixture verification fails, or no grant is returned.
pub fn approved_grant(
    owner: &mut vor_vault::Vault,
    attempt: &vor_crypto::pairing::JoinAttempt,
) -> vor_crypto::pairing::SignedAccessGrant {
    let vor_vault::pairing::AccessPoll::Granted(grant) =
        approve_and_poll(owner, attempt, attempt.request())
            .expect("owner approves the joining device")
    else {
        panic!("an invitation admits")
    };
    *grant
}

/// [`approved_grant`], accepted: the joined session.
///
/// # Panics
/// If the fixture cannot obtain a grant or the joiner rejects it.
pub fn admit_attempt(
    owner: &mut vor_vault::Vault,
    attempt: &vor_crypto::pairing::JoinAttempt,
) -> GroupSession {
    attempt
        .accept(&approved_grant(owner, attempt))
        .expect("joiner accepts the grant")
        .0
}

/// The grant `owner` admits a new device with, and that device's attempt: an
/// invitation for `access`, a join attempt drawing from `join`, and the
/// access poll.
fn granted(
    owner: &mut vor_vault::Vault,
    access: vor_core::vault::MemberAccess,
    join: Provider,
) -> (
    vor_crypto::pairing::SignedAccessGrant,
    vor_crypto::pairing::JoinAttempt,
) {
    let attempt = invited_attempt(owner, &policy(access), join);
    (approved_grant(owner, &attempt), attempt)
}

/// `attempt`'s local vault at `path` with `grant` installed.
///
/// # Panics
/// If the pending join cannot be persisted, its lease is absent, or grant installation fails.
pub fn install(
    path: &std::path::Path,
    attempt: vor_crypto::pairing::JoinAttempt,
    grant: &vor_crypto::pairing::SignedAccessGrant,
) -> vor_vault::local::LocalVault {
    let mut local =
        vor_vault::local::LocalVault::from_join_attempt(path, test_master_key_arc(), attempt)
            .expect("persist the join attempt");
    let lease = local.join_lease().expect("a pending join");
    local
        .install_access_for(&lease, grant)
        .expect("install the grant");
    local
}

/// A new member's local vault at `path`, admitted by `owner` exactly as a
/// joining device is: see [`granted`], then the grant's installation.
pub fn join_local(
    owner: &mut vor_vault::Vault,
    access: vor_core::vault::MemberAccess,
    path: &std::path::Path,
    join: Provider,
) -> vor_vault::local::LocalVault {
    let (grant, attempt) = granted(owner, access, join);
    install(path, attempt, &grant)
}

/// `attempt`, made from one of `owner`'s invitations, admitted through
/// the owner's access poll and installed at `path`.
pub fn installed(
    owner: &mut vor_vault::Vault,
    attempt: vor_crypto::pairing::JoinAttempt,
    path: &std::path::Path,
) -> vor_vault::local::LocalVault {
    let grant = approved_grant(owner, &attempt);
    install(path, attempt, &grant)
}

/// The vault at `path` opened again from `open`: the engine as a restart
/// finds it, in a member's home of its own ([`member_root`]).
fn reopen(local: vor_vault::local::LocalVault, open: Provider) -> vor_vault::Vault {
    let (path, group) = (local.path().to_owned(), local.group_id());
    drop(local);
    vor_vault::Vault::open(&path, group, test_master_key_arc(), open)
        .expect("open the joined vault")
}

/// [`join_local`], with the stored vault opened again from `open` and
/// synced once with `owner`, as a device that was let in syncs first: that
/// sync brings a reader the authority's key grant.
pub fn join_vault(
    owner: &mut vor_vault::Vault,
    access: vor_core::vault::MemberAccess,
    path: &std::path::Path,
    join: Provider,
    open: Provider,
) -> vor_vault::Vault {
    let member = reopen(join_local(owner, access, path, join), open);
    first_sync(owner, member)
}

/// `member`, synced once with `owner` after joining.
fn first_sync(owner: &mut vor_vault::Vault, mut member: vor_vault::Vault) -> vor_vault::Vault {
    sync(&mut member, owner).expect("the joined device's first sync");
    member
}

/// [`join_vault`], and the session the device joined with, which a modified
/// client keeps to sign and seal what its vault never would.
///
/// # Panics
/// If invitation, admission, grant acceptance, persistence, reopening, or initial sync fails.
pub fn joined_with_session(
    owner: &mut vor_vault::Vault,
    access: vor_core::vault::MemberAccess,
    path: &std::path::Path,
    join: Provider,
    open: Provider,
) -> (vor_vault::Vault, GroupSession) {
    let (grant, attempt) = granted(owner, access, join);
    let (session, _) = attempt.accept(&grant).expect("joiner accepts the grant");
    let member = reopen(install(path, attempt, &grant), open);
    (first_sync(owner, member), session)
}
/// Member `session` meets `owner` at the owner's current address, as its
/// device would, which ends the invitation that admitted it.
///
/// # Panics
/// If the session lacks its member identity or owner keys, handshake creation fails,
/// or the owner cannot plan or answer the connection.
pub fn meet(owner: &mut vor_vault::Vault, session: &GroupSession) {
    use vor_crypto::noise;
    let device = session.device_id().expect("a member session");
    let secrets =
        vor_crypto::device::DeviceSecrets::derive(test_master_key(), session.group_id(), device);
    let owner_keys = session
        .transport_keys(session.committer())
        .expect("the owner's keys");
    let (first, _) = noise::initiate(
        secrets.noise(),
        owner_keys.noise(),
        noise::Responder::Member(owner_keys.kem()),
        &session
            .member_hello(&vor_crypto::connection::HelloEvidence::new(None, None))
            .expect("member hello"),
        session.provider().random_array().expect("entropy"),
    )
    .expect("noise initiate");
    let current = owner
        .access()
        .unwrap()
        .service_plan()
        .expect("a plan")
        .current()
        .generation();
    owner
        .respond(
            &first,
            vor_vault::plan::Served::Generation(current),
            unpaced_moment(),
        )
        .expect("the owner answers its member");
}

/// Remove `device` from `owner`'s vault through the owner's own removal
/// request and approval.
///
/// # Panics
/// If the removal request or its approval fails.
pub fn remove(owner: &mut vor_vault::Vault, device: vor_ids::DeviceKey) {
    let id = owner.request_removal(device).expect("request the removal");
    approve_in(owner, &[vor_vault::approve::Ask::Removal(id)]).expect("approve the removal");
}

/// `n` vaults of `group` in `directory`: the owner's, then `n - 1` members
/// admitted with read and write access through [`join_vault`], every one
/// synchronized with the owner and met at its current address, so each
/// holds and has proved the owner's epoch. Device `i` draws from `seed`'s streams `member-{i}` and
/// `member-{i}-open`.
pub fn vault_group(
    directory: &std::path::Path,
    group: GroupId,
    n: usize,
    seed: u64,
    clock: &Arc<Clock>,
) -> Vec<vor_vault::Vault> {
    vault_group_from(directory, group, n, |i, stream| match stream {
        "join" => provider(seed, &format!("member-{i}"), clock),
        other => provider(seed, &format!("member-{i}-{other}"), clock),
    })
}

/// [`vault_group`], device `i` drawing its stream `name` from
/// `provider(i, name)`: the owner's `join` creates its vault, a member's
/// `join` and `open` admit and reopen it.
///
/// # Panics
/// If `n` is zero, a device cannot be created or admitted, or catch-up sync fails.
pub fn vault_group_from(
    directory: &std::path::Path,
    group: GroupId,
    n: usize,
    provider: impl Fn(usize, &str) -> Provider,
) -> Vec<vor_vault::Vault> {
    assert!(n >= 1, "a vault has an owner");
    let mut owner = owner_vault(&directory.join("0.db"), group, provider(0, "join"));
    let mut members: Vec<vor_vault::Vault> = (1..n)
        .map(|i| {
            join_vault(
                &mut owner,
                vor_core::vault::MemberAccess::ReadWrite,
                &directory.join(format!("{i}.db")),
                provider(i, "join"),
                provider(i, "open"),
            )
        })
        .collect();
    // A member that joined before the last admission catches up at the
    // owner's earlier address; its second Sync meets the owner at the
    // current one, so the owner keeps no earlier generation for it.
    for _ in 0..2 {
        for member in &mut members {
            sync(member, &mut owner).expect("the member catches up with the owner");
        }
    }
    let mut vaults = vec![owner];
    vaults.append(&mut members);
    vaults
}

/// [`vault_group_from`], each device's vault then closed and unlocked
/// again as a local vault from its stream `unlock`, as the application
/// holds it.
///
/// # Panics
/// If group setup fails, a stored vault is not locked, or unlocking fails.
pub fn local_group(
    directory: &std::path::Path,
    group: GroupId,
    n: usize,
    provider: impl Fn(usize, &str) -> Provider,
) -> Vec<vor_vault::local::LocalVault> {
    drop(vault_group_from(directory, group, n, &provider));
    (0..n)
        .map(|i| {
            let mut local =
                vor_vault::local::LocalVault::at(&directory.join(format!("{i}.db")), group);
            local
                .state()
                .locked()
                .expect("a stored vault opens locked")
                .unlock(test_master_key_arc(), provider(i, "unlock"))
                .expect("unlock the vault");
            local
        })
        .collect()
}

/// Every address `vault` hosts, with who may discover it and what it serves.
/// Empty when the vault has no plan.
#[must_use]
pub fn served(
    vault: &vor_vault::Vault,
) -> Vec<(
    vor_ids::OnionAddress,
    vor_crypto::onion::Discovery,
    vor_vault::plan::Served,
)> {
    vault
        .access()
        .and_then(|grant| grant.service_plan())
        .map_or_else(|_| Vec::new(), |plan| served_by(&plan))
}

/// Every address `plan` hosts, with who may discover it and what it serves.
#[must_use]
pub fn served_by(
    plan: &vor_vault::plan::ServicePlan,
) -> Vec<(
    vor_ids::OnionAddress,
    vor_crypto::onion::Discovery,
    vor_vault::plan::Served,
)> {
    plan.services()
        .into_iter()
        .map(|service| {
            (
                service.secret().address(),
                service.discovery().clone(),
                service.service().served(),
            )
        })
        .collect()
}

/// The service of `target` that `dialer` reaches when it dials `target`'s
/// device: the first of its candidates that `target` hosts and lets `dialer`
/// discover.
#[must_use]
pub fn reach(
    dialer: &vor_vault::Vault,
    target: &vor_vault::Vault,
) -> Option<vor_vault::plan::Served> {
    let device = target.device_id().ok()?;
    let candidates = dialer
        .access()
        .and_then(|grant| grant.dial_candidates(device))
        .ok()?;
    let key = dialer.discovery_secret().public();
    let hosted = served(target);
    candidates.iter().find_map(|contact| {
        hosted
            .iter()
            .find(|(address, discovery, _)| *address == contact.address() && discovery.admits(&key))
            .map(|(_, _, served)| *served)
    })
}

/// One device's ports onto a mock network: how it dials, and where it hosts.
#[derive(Clone)]
pub struct Device {
    pub dial: std::sync::Arc<dyn vor_onion::DialPort>,
    pub host: std::sync::Arc<dyn vor_onion::OnionHostPort>,
}

/// A new device on `network`, dialing and hosting as its own node.
#[must_use]
pub fn device(network: &std::sync::Arc<vor_onion::MockNetwork>) -> Device {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let node = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    Device {
        dial: network.dial_port(node),
        host: network.host_port(node),
    }
}

/// The hosted key seeded by `byte`.
#[must_use]
pub fn hosted_key(byte: u8) -> vor_crypto::onion::HostedKey {
    vor_crypto::onion::HostedKey::for_tests(&[byte; 32])
}

/// A service at the address of [`hosted_key`] `byte`, hosted by network user
/// `byte`.
///
/// # Panics
/// If the mock network cannot host the address, including when it is already hosted.
#[must_use]
pub fn host(network: &std::sync::Arc<vor_onion::MockNetwork>, byte: u8) -> vor_onion::Hosted {
    use vor_onion::OnionHostPort;
    network
        .host_port(u64::from(byte))
        .host(
            &hosted_key(byte),
            vor_onion::Ports::Sync,
            &vor_crypto::onion::Discovery::Open,
        )
        .expect("an unused address")
}

/// The discovery secret mock callers dial with.
#[must_use]
pub fn caller() -> vor_crypto::onion::DiscoverySecret {
    vor_crypto::onion::DiscoverySecret::from_seed(&[0xCA; 32])
}

/// The first message of `arrival` and its stream, admitted at once, as a
/// responder that takes every caller would.
///
/// # Panics
/// If the first message is absent, malformed, or does not arrive within its stall window.
pub async fn admit_arrival(arrival: vor_onion::Arrival) -> (Vec<u8>, vor_onion::TransportStream) {
    let (first, unadmitted) = arrival
        .first_message(vor_onion::StallRule::default())
        .await
        .expect("a first message within its window")
        .expect("a first message");
    (first, unadmitted.admit())
}

/// Messages of the sizes a sync connection carries, filled with one byte,
/// for tests that move bytes rather than sealed frames.
pub mod wire {
    use vor_crypto::noise::{CELL_BYTES, FIRST_MESSAGE_BYTES, REPLY_BYTES};

    /// A caller's first message.
    #[must_use]
    pub fn first(byte: u8) -> Vec<u8> {
        vec![byte; FIRST_MESSAGE_BYTES]
    }

    /// A responder's reply.
    #[must_use]
    pub fn reply(byte: u8) -> Vec<u8> {
        vec![byte; REPLY_BYTES]
    }

    /// `count` cells.
    #[must_use]
    pub fn cells(count: usize, byte: u8) -> Vec<u8> {
        vec![byte; count * CELL_BYTES]
    }

    /// One cell.
    #[must_use]
    pub fn cell(byte: u8) -> Vec<u8> {
        cells(1, byte)
    }
}

/// The next frame the peer sealed on `stream`, opened from as many cells as
/// it takes; `None` once the stream ends first.
///
/// # Panics
/// If a received cell fails channel authentication or frame validation.
pub async fn received(
    stream: &mut vor_onion::TransportStream,
    inbound: &mut vor_vault::connection::channel::Inbound,
) -> Option<vor_vault::connection::channel::Received> {
    loop {
        let cell = stream.recv().await.ok()?;
        if let Some(received) = inbound.open(&cell).expect("a cell the channel opens") {
            return Some(received);
        }
    }
}

/// One connection over `network` through `dial` to a service hosted by
/// node `to`: the caller's end and the end the service accepted. The service
/// is withdrawn once it accepted; the streams outlive it.
///
/// # Panics
/// If hosting, dialing, or accepting the mock connection fails.
pub async fn pipe(
    network: &std::sync::Arc<vor_onion::MockNetwork>,
    dial: &dyn vor_onion::DialPort,
    to: u64,
) -> (vor_onion::TransportStream, vor_onion::Arrival) {
    use vor_onion::{OnionHostPort, SyncDial};
    let mut seed = [0x9e; 32];
    seed[..8].copy_from_slice(&to.to_le_bytes());
    let secret = vor_crypto::onion::HostedKey::for_tests(&seed);
    let hosted = network
        .host_port(to)
        .host(
            &secret,
            vor_onion::Ports::Sync,
            &vor_crypto::onion::Discovery::Open,
        )
        .expect("an unused address");
    let caller = vor_crypto::onion::DiscoverySecret::from_seed(&[0x9f; 32]);
    let outgoing = dial
        .sync(secret.address(), &caller)
        .await
        .expect("a reachable service");
    let incoming = hosted.accept().await.expect("an accepted stream");
    (outgoing, incoming)
}

/// Whether either device can reach the other.
#[must_use]
pub fn linked(a: &vor_vault::Vault, b: &vor_vault::Vault) -> bool {
    reach(a, b).is_some() || reach(b, a).is_some()
}

pub mod link;

/// One admitted connection between `a` and `b` through the production
/// handshake. Only devices that can reach each other meet: `a` dials when it
/// can reach `b`, and otherwise `b` dials. Returns a's connection to b and
/// b's connection to a.
///
/// # Errors
/// Returns unauthorized when neither device can reach the other, or the production
/// handshake error when the selected connection fails.
pub fn connect(
    a: &mut vor_vault::Vault,
    b: &mut vor_vault::Vault,
) -> Result<
    (
        vor_vault::connection::Connection,
        vor_vault::connection::Connection,
    ),
    vor_vault::connection::PeerError,
> {
    if let Some(served) = reach(a, b) {
        return link::handshake(a, b, served);
    }
    match reach(b, a) {
        Some(served) => link::handshake(b, a, served).map(|(b_view, a_view)| (a_view, b_view)),
        None => Err(vor_crypto::connection::ConnectionError::Unauthorized.into()),
    }
}

/// One whole sweep between `a` and `b` over a fresh connection, every frame
/// carried in order.
///
/// # Errors
/// Returns connection establishment, frame exchange, or sweep completion failures.
pub fn sweep(
    a: &mut vor_vault::Vault,
    b: &mut vor_vault::Vault,
) -> Result<vor_crypto::connection::ExchangeOutcome, vor_vault::connection::PeerError> {
    let mut connection = link::Link::open(a, b)?;
    connection.run(&mut link::Ends { a, b })
}

/// The owner's catch-up meeting with `member`, dialed by the member: it
/// carries commits only, and brings the member to the owner's epoch.
///
/// # Panics
/// When the meeting asks for anything else or leaves the member behind.
pub fn catch_up(member: &mut vor_vault::Vault, owner: &mut vor_vault::Vault) {
    assert_eq!(
        sweep(member, owner).expect("a catch-up meeting"),
        vor_crypto::connection::ExchangeOutcome::Retry
    );
    assert_eq!(member.epoch(), owner.epoch());
}

/// Catch-up meetings the owner dials, each carrying its commits, until
/// `member` reaches the owner's epoch.
///
/// # Panics
/// When a meeting asks for anything but a retry at the next epoch.
pub fn owner_catch_up(owner: &mut vor_vault::Vault, member: &mut vor_vault::Vault) {
    while member.epoch() != owner.epoch() {
        assert_eq!(
            sweep(owner, member).expect("a catch-up meeting"),
            vor_crypto::connection::ExchangeOutcome::Retry
        );
    }
}

/// The vault at `path` in `group` opened again under the test master key,
/// as a new process would, drawing entropy from `seed`'s stream `label`.
///
/// # Panics
/// When the vault does not open.
#[must_use]
pub fn reopen_vault(path: &Path, group: GroupId, seed: u64, label: &str) -> vor_vault::Vault {
    vor_vault::Vault::open(
        path,
        group,
        test_master_key_arc(),
        provider(seed, label, &clock()),
    )
    .expect("the vault opens again")
}

/// `text` as a password.
///
/// # Panics
/// When `text` is no password.
#[must_use]
pub fn password(text: &str) -> vor_keys::Password {
    vor_keys::Password::new(text.to_owned()).expect("a password")
}

/// A one-byte value.
///
/// # Panics
/// Never: one byte is a value.
#[must_use]
pub fn value(byte: u8) -> vor_core::vault::EntryContent {
    vor_core::vault::EntryContent::Value(
        vor_core::vault::EntryValue::new(vec![byte]).expect("a one-byte value"),
    )
}

/// Copy the directory tree at `from` to the new directory `to`.
///
/// # Panics
/// When any of it cannot be copied.
pub fn copy_directory(from: &Path, to: &Path) {
    std::fs::create_dir(to).expect("the copy's directory");
    for entry in std::fs::read_dir(from).expect("the directory to copy") {
        let path = entry.expect("a directory entry").path();
        let target = to.join(path.file_name().expect("an entry's name"));
        if path.is_dir() {
            copy_directory(&path, &target);
        } else {
            std::fs::copy(&path, &target).expect("a copied file");
        }
    }
}

/// Sweep these small fixture vaults until an exchange finishes. Membership
/// catch-up and exhausted work allowances both require a fresh connection.
/// This engine-level helper does not model time; adapter tests separately
/// enforce one attempt per paced round.
///
/// # Errors
/// Returns non-yielding sweep failures, or a protocol error if the finite catch-up
/// and continuation budget is exhausted.
pub fn sync(
    a: &mut vor_vault::Vault,
    b: &mut vor_vault::Vault,
) -> Result<(), vor_vault::connection::PeerError> {
    use vor_crypto::connection::ExchangeOutcome;
    use vor_vault::connection::PeerError;

    // Leave a finite continuation budget in addition to membership catch-up.
    // A liveness failure must still fail the test, never spin until green.
    const CONTINUATIONS: u64 = 16;
    for _ in 0..=a.epoch().get().abs_diff(b.epoch().get()) + CONTINUATIONS {
        match sweep(a, b) {
            Ok(ExchangeOutcome::Finished) => return Ok(()),
            Ok(ExchangeOutcome::Retry) | Err(PeerError::Yielded) => {}
            Err(error) => return Err(error),
        }
    }
    Err(vor_vault::connection::PeerError::Protocol)
}

/// A join attempt from an invitation signed directly by an MLS owner session,
/// for tests below the vault layer. The advertised Noise key is a fixed value.
///
/// # Panics
/// If the owner is not the committer, cannot issue an invitation, or the join attempt fails.
pub fn session_attempt(
    owner: &GroupSession,
    provider: vor_crypto::Provider,
) -> vor_crypto::pairing::JoinAttempt {
    let invitation = owner
        .as_committer()
        .expect("the committer")
        .create_invitation(owner_address())
        .expect("owner issues an invitation");
    vor_crypto::pairing::JoinAttempt::from_invitation(
        &invitation,
        vor_crypto::pairing::DispatchWindow::IMMEDIATE,
        test_master_key(),
        provider,
    )
    .expect("join from invitation")
}

/// Runtime handle for synchronous command tests that perform no network work.
///
/// # Panics
/// If the current-thread Tokio runtime cannot be built.
#[must_use]
pub fn command_runtime() -> &'static tokio::runtime::Runtime {
    static RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("command test runtime")
    })
}

/// Sign exact history as `exporter`, then exercise the real receiver checks.
/// Fixtures can deliberately sign history outside the exporter's permissions.
///
/// # Errors
/// Propagates signing and receiver authorization failures.
pub fn prune_evidence(
    exporter: &vor_crypto::GroupSession,
    policy: &vor_crypto::policy_checkpoint::PolicyCheckpoint,
    request: vor_crypto::prune_ask::SignedPruneAsk,
    versions: Vec<vor_core::vault::SealedVersion>,
    prunes: Vec<vor_core::prune::PruneRecord>,
) -> Result<vor_crypto::prune_evidence::PruneEvidence, vor_crypto::CryptoError> {
    exporter
        .attest_prune_history(&request, &versions, &prunes)?
        .verify(policy, request, versions, prunes)
}
