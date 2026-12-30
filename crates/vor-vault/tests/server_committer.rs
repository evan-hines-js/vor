//! A server committer with the authority key elsewhere. The owner's device,
//! which holds the vault's authority key, names a member without it, the
//! server, the vault's committer. From then on approvals and approval
//! requests travel only through the vault: the server asks with a signed
//! approval request, the owner approves with a signed approval, and every
//! member relays both as it syncs, however many hops lie between them.
//!
//! Each world is seeded: the relays between the owner and the server, the
//! order of the hops, and the repeated syncs that deliver every record more
//! than once. After every step the server has made exactly the commits the
//! owner approved, each once.
use std::time::Duration;
use vor_core::vault::MemberAccess;
use vor_crypto::approvals::{Action, Asked};
use vor_ids::{DeviceKey, GroupId};
use vor_test_fixtures::link::{End, Ends, Link};
use vor_test_fixtures::RevealAllForTest;
use vor_vault::connection::{AuthorityRecord, Payload, PeerFrame};
use vor_vault::{OwnerAction, Vault, VaultError};

const GROUP: GroupId = GroupId::from_bytes([0x5E; 32]);
const OWNER: usize = 0;
const SERVER: usize = 1;

/// A seeded stream of choices.
struct Draws(u64);

impl Draws {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, bound: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(bound).expect("fixture bound fits u64"))
            .expect("remainder is smaller than a usize bound")
    }
}

/// The owner, the server and the relays between them, all at the owner's
/// epoch, every member in a home of its own that derives no authority key.
struct World {
    directory: vor_test_fixtures::TemporaryStorageDir,
    clock: std::sync::Arc<vor_sim::Clock>,
    seed: u64,
    vaults: Vec<Vault>,
    draws: Draws,
}

impl World {
    fn new(seed: u64, relays: usize) -> Self {
        let directory = vor_test_fixtures::vault_directory();
        let clock = vor_test_fixtures::clock();
        let vaults =
            vor_test_fixtures::vault_group(directory.path(), GROUP, 2 + relays, seed, &clock);
        Self {
            directory,
            clock,
            seed,
            vaults,
            draws: Draws(seed),
        }
    }

    fn device(&self, slot: usize) -> DeviceKey {
        self.vaults[slot].device_id().unwrap()
    }

    /// One finished exchange between `a` and `b`, whoever is behind
    /// catching up first.
    fn sync(&mut self, a: usize, b: usize) {
        assert_ne!(a, b);
        let (low, high) = self.vaults.split_at_mut(a.max(b));
        vor_test_fixtures::sync(&mut low[a.min(b)], &mut high[0]).unwrap();
    }

    /// Every member meets the committer, `SERVER`, and holds its epoch:
    /// a member behind takes commits only from the committer.
    fn catch_up(&mut self) {
        for slot in (0..self.vaults.len()).filter(|slot| *slot != SERVER) {
            self.sync(slot, SERVER);
            assert_eq!(self.vaults[slot].epoch(), self.vaults[SERVER].epoch());
        }
    }

    /// Sync along `path`, one hop after another.
    fn along(&mut self, path: &[usize]) {
        for hop in path.windows(2) {
            self.sync(hop[0], hop[1]);
        }
    }

    /// The relays in a seeded order: the one path between the owner and
    /// the server, which never meet directly.
    fn relay_path(&mut self) -> Vec<usize> {
        let mut relays: Vec<usize> = (2..self.vaults.len()).collect();
        for i in (1..relays.len()).rev() {
            let j = self.draws.below(i + 1);
            relays.swap(i, j);
        }
        relays
    }

    /// Seeded syncs between relays next to each other on `path`, which
    /// deliver every record they carry again.
    fn repeat(&mut self, path: &[usize], times: usize) {
        for _ in 0..times {
            let at = self.draws.below(path.len() - 1);
            self.sync(path[at], path[at + 1]);
        }
    }

    /// The owner names the server committer, the server takes the role
    /// with its next commit, and every member follows it.
    fn hand_to_server(&mut self) {
        let server = self.device(SERVER);
        let epoch = self.vaults[OWNER].epoch();
        vor_test_fixtures::approve_in(
            &mut self.vaults[OWNER],
            &[vor_vault::approve::Ask::Committer(server)],
        )
        .unwrap();
        // The owner commits nothing more once it holds the approval of its
        // successor.
        assert_eq!(self.vaults[OWNER].epoch(), epoch);
        self.sync(OWNER, SERVER);
        assert_eq!(self.vaults[SERVER].epoch(), epoch.next().unwrap());
        assert_eq!(committer(&self.vaults[SERVER]), server);
        self.catch_up();
        for vault in &self.vaults {
            assert_eq!(committer(vault), server);
        }
    }
}

fn committer(vault: &Vault) -> DeviceKey {
    vault.membership_view().unwrap().committer
}

fn members(vault: &Vault) -> Vec<DeviceKey> {
    vault
        .membership_view()
        .unwrap()
        .members
        .into_iter()
        .map(|member| member.device)
        .collect()
}

fn awaiting(vault: &Vault) -> Vec<Asked> {
    vault.membership_view().unwrap().awaiting
}

/// `attempt`, granted, installed at `path` and opened in a home of its own.
fn admitted(
    world: &World,
    attempt: vor_crypto::pairing::JoinAttempt,
    grant: &vor_crypto::pairing::SignedAccessGrant,
    name: &str,
) -> Vault {
    let path = world.directory.path().join(format!("{name}.db"));
    drop(vor_test_fixtures::install(&path, attempt, grant));
    Vault::open(
        &path,
        GROUP,
        vor_test_fixtures::test_master_key_arc(),
        vor_test_fixtures::provider(world.seed, &format!("{name}-open"), &world.clock),
    )
    .unwrap()
}

/// A committer without the authority key holds requests and commits none:
/// it cannot approve a removal, name a committer, prune or change a
/// setting. Each change waits for the owner's approval, and applies once.
#[test]
fn a_server_committer_applies_only_approved_actions() {
    for seed in [5101, 5102, 5103] {
        let mut world = World::new(seed, 2);
        world.hand_to_server();
        let target = world.device(3);
        let request = world.vaults[2].request_removal(target).unwrap();
        world.sync(2, SERVER);
        let epoch = world.vaults[SERVER].epoch();
        let server = &mut world.vaults[SERVER];
        // The server's home derives another key than the vault's authority
        // key: every plan it makes, it cannot sign.
        let home = vor_keys::MasterKey::for_test(b"the server's home", b"committer").unwrap();
        let signer = vor_crypto::approvals::AuthoritySigner::derive(home.authority_root(), GROUP);
        for ask in [
            vor_vault::approve::Ask::Removal(request),
            vor_vault::approve::Ask::Committer(target),
            vor_vault::approve::Ask::Settings(vor_crypto::approvals::SettingsChange::VersionLimit(
                vor_crypto::VersionLimit::AtMost(std::num::NonZeroU16::MIN),
            )),
            vor_vault::approve::Ask::Settings(
                vor_crypto::approvals::SettingsChange::OnionRetention(
                    vor_crypto::OnionRetention::Days(std::num::NonZeroU16::MIN),
                ),
            ),
        ] {
            let plan = server.plan(&[ask]).unwrap().expect("a plan");
            assert!(matches!(
                plan.sign(
                    &signer,
                    &vor_test_fixtures::provider(seed, "server", &world.clock)
                ),
                Err(VaultError::OwnerOnly(OwnerAction::Membership))
            ));
        }
        assert_eq!(server.epoch(), epoch);
        assert!(members(server).contains(&target));

        // The request reaches the owner; until it approves, nothing changes.
        world.sync(OWNER, SERVER);
        assert!(matches!(
            awaiting(&world.vaults[OWNER])[..],
            [Asked::Removal { id, device, .. }] if id == request && device == target
        ));
        world.sync(OWNER, SERVER);
        assert_eq!(world.vaults[SERVER].epoch(), epoch);

        vor_test_fixtures::approve_in(
            &mut world.vaults[OWNER],
            &[vor_vault::approve::Ask::Removal(request)],
        )
        .unwrap();
        // The owner is no committer: its approval commits nothing here.
        assert_eq!(world.vaults[OWNER].epoch(), epoch);
        world.sync(OWNER, SERVER);
        assert_eq!(world.vaults[SERVER].epoch(), epoch.next().unwrap());
        assert!(!members(&world.vaults[SERVER]).contains(&target));
        // Delivered again, the approval changes nothing.
        for _ in 0..3 {
            world.sync(OWNER, SERVER);
            world.sync(2, SERVER);
        }
        assert_eq!(world.vaults[SERVER].epoch(), epoch.next().unwrap());
        assert_eq!(awaiting(&world.vaults[OWNER]).len(), 0);
    }
}

/// A join answered by the server reaches the owner over several hops as a
/// signed approval request; the owner's device derives the join code from
/// it, the same code the joining device shows, and approves; the approval
/// travels back over the same hops and the server admits the device once,
/// however often the records arrive again.
#[test]
fn an_approval_reaches_the_committer_over_several_hops_and_applies_once() {
    for seed in [5201, 5202, 5203, 5204] {
        let relays = 2 + usize::try_from(seed % 3).expect("remainder is below three");
        let mut world = World::new(seed, relays);
        world.hand_to_server();
        let relay_path = world.relay_path();
        let mut path = vec![SERVER];
        path.extend(&relay_path);
        path.push(OWNER);

        let attempt = vor_test_fixtures::invited_attempt(
            &mut world.vaults[SERVER],
            &vor_test_fixtures::policy(MemberAccess::Contributor),
            vor_test_fixtures::provider(seed, "joiner", &world.clock),
        );
        assert!(matches!(
            vor_test_fixtures::poll(&mut world.vaults[SERVER], &attempt, attempt.request()),
            Ok(vor_vault::pairing::AccessPoll::AwaitingVerification)
        ));
        let epoch = world.vaults[SERVER].epoch();
        world.along(&path);
        world.repeat(&path, 4);
        let [Asked::Join { admission, code }] = awaiting(&world.vaults[OWNER])[..] else {
            panic!("one join waits for the owner's approval");
        };
        assert_eq!(code, attempt.join_code());
        assert_eq!(admission.device, attempt.device_id());
        assert_eq!(admission.access, MemberAccess::Contributor);
        assert_eq!(world.vaults[SERVER].epoch(), epoch);

        vor_test_fixtures::verify_join(&mut world.vaults[OWNER], attempt.device_id()).unwrap();
        assert_eq!(world.vaults[OWNER].epoch(), epoch);
        let back: Vec<usize> = path.iter().rev().copied().collect();
        world.along(&back);
        assert_eq!(world.vaults[SERVER].epoch(), epoch.next().unwrap());
        world.catch_up();
        world.repeat(&path, 8);
        world.along(&back);
        world.along(&path);
        assert_eq!(world.vaults[SERVER].epoch(), epoch.next().unwrap());
        for vault in &world.vaults {
            assert_eq!(vault.epoch(), epoch.next().unwrap());
            assert!(members(vault).contains(&attempt.device_id()));
        }
        assert_eq!(awaiting(&world.vaults[OWNER]).len(), 0);

        let vor_vault::pairing::AccessPoll::Granted(grant) =
            vor_test_fixtures::poll(&mut world.vaults[SERVER], &attempt, attempt.request())
                .unwrap()
        else {
            panic!("the server answers with the grant");
        };
        let mut joined = admitted(&world, attempt, &grant, "joined");
        let at = world.vaults.len();
        world.vaults.push(joined);
        world.sync(at, SERVER);
        joined = world.vaults.pop().unwrap();
        assert_eq!(joined.epoch(), world.vaults[SERVER].epoch());
        assert_eq!(committer(&joined), world.device(SERVER));
    }
}

/// Send `record` from `from`'s end of a fresh connection to `to`, as a
/// member relaying it would.
fn relay(from: &mut Vault, to: &mut Vault, record: AuthorityRecord) {
    let mut link = Link::open(from, to).unwrap();
    let frame = PeerFrame::Data(Payload::Authority(Box::new(record)));
    let _ = link.inject(&mut Ends { a: from, b: to }, End::A, frame);
}

/// An approval the vault's state already settles, one replacing an
/// earlier committer, and one of another vault each reach the committer
/// and change nothing.
#[test]
fn a_replayed_or_foreign_approval_changes_nothing() {
    let mut world = World::new(5301, 2);
    world.hand_to_server();
    let target = world.device(3);
    let request = world.vaults[2].request_removal(target).unwrap();
    world.sync(2, SERVER);
    world.sync(OWNER, SERVER);
    let [asked] = awaiting(&world.vaults[OWNER])[..] else {
        panic!("one removal waits for the owner's approval");
    };
    vor_test_fixtures::approve_in(
        &mut world.vaults[OWNER],
        &[vor_vault::approve::Ask::Removal(request)],
    )
    .unwrap();
    world.sync(OWNER, SERVER);
    world.sync(2, SERVER);
    let epoch = world.vaults[SERVER].epoch();
    assert!(!members(&world.vaults[SERVER]).contains(&target));
    let relayed = world.device(2);
    let replays = [
        vor_test_fixtures::approve(GROUP, asked.action()),
        vor_test_fixtures::approve(
            GROUP,
            Action::Committer {
                device: relayed,
                replaces: vor_core::EpochId::FIRST,
            },
        ),
        vor_test_fixtures::approve(
            GroupId::from_bytes([0x5F; 32]),
            Action::Remove {
                device: relayed,
                admitted: vor_core::EpochId::FIRST,
            },
        ),
    ];
    for approval in replays {
        let (low, high) = world.vaults.split_at_mut(2);
        relay(
            &mut high[0],
            &mut low[SERVER],
            AuthorityRecord::Approval(approval),
        );
        world.sync(2, SERVER);
        assert_eq!(world.vaults[SERVER].epoch(), epoch);
    }
    assert_eq!(committer(&world.vaults[SERVER]), world.device(SERVER));
    assert!(members(&world.vaults[SERVER]).contains(&relayed));
}

/// The server withholds every commit: the approvals the owner makes never
/// reach a committer that applies them. The owner names itself committer
/// again, applies its own pending approval, and every member follows it;
/// the server that withheld follows too once it returns.
#[test]
fn the_authority_takes_the_role_back_from_a_committer_withholding_commits() {
    let mut world = World::new(5401, 2);
    world.hand_to_server();
    let target = world.device(3);
    let request = world.vaults[2].request_removal(target).unwrap();
    world.sync(2, SERVER);
    world.sync(OWNER, SERVER);
    // From here on the server withholds: no record reaches it, and it
    // commits nothing.
    let epoch = world.vaults[OWNER].epoch();
    vor_test_fixtures::approve_in(
        &mut world.vaults[OWNER],
        &[vor_vault::approve::Ask::Removal(request)],
    )
    .unwrap();
    assert!(world.clock.advance(Duration::from_hours(5 * 24)));
    world.sync(OWNER, 2);
    assert_eq!(world.vaults[OWNER].epoch(), epoch);

    let owner = world.device(OWNER);
    vor_test_fixtures::approve_in(
        &mut world.vaults[OWNER],
        &[vor_vault::approve::Ask::Committer(owner)],
    )
    .unwrap();
    assert_eq!(committer(&world.vaults[OWNER]), owner);
    // The pending removal applies under the owner's own approval, with the
    // owner's own request, as soon as it is the committer.
    assert_eq!(world.vaults[OWNER].epoch().get(), epoch.get() + 2);
    assert!(!members(&world.vaults[OWNER]).contains(&target));
    world.sync(OWNER, 2);
    world.sync(OWNER, 2);
    assert_eq!(world.vaults[2].epoch(), world.vaults[OWNER].epoch());

    // The server returns, follows the owner, and commits nothing of its own.
    world.sync(OWNER, SERVER);
    world.sync(OWNER, SERVER);
    assert_eq!(world.vaults[SERVER].epoch(), world.vaults[OWNER].epoch());
    assert_eq!(committer(&world.vaults[SERVER]), owner);
    assert!(world.vaults[SERVER]
        .access()
        .unwrap()
        .open_invitations()
        .is_err());
}

/// The owner is away for days while a join waits on the server, past the
/// invitation's open day and inside its bound window: the joining device
/// keeps polling and hears it waits, members keep syncing, and the owner's
/// approval admits it when it returns.
#[test]
fn a_join_waits_on_the_server_while_the_authority_is_away_for_days() {
    let mut world = World::new(5501, 1);
    world.hand_to_server();
    let attempt = vor_test_fixtures::invited_attempt(
        &mut world.vaults[SERVER],
        &vor_test_fixtures::policy(MemberAccess::ReadOnly),
        vor_test_fixtures::provider(5501, "joiner", &world.clock),
    );
    let joiner = attempt.device_id();
    for _ in 0..10 {
        assert!(matches!(
            vor_test_fixtures::poll(&mut world.vaults[SERVER], &attempt, attempt.request()),
            Ok(vor_vault::pairing::AccessPoll::AwaitingVerification)
        ));
        world.sync(2, SERVER);
        assert!(world.clock.advance(Duration::from_hours(24)));
    }
    assert!(!members(&world.vaults[SERVER]).contains(&joiner));

    // The owner returns and meets the committer.
    world.sync(OWNER, SERVER);
    let [Asked::Join { code, .. }] = awaiting(&world.vaults[OWNER])[..] else {
        panic!("the join waits for the owner");
    };
    assert_eq!(code, attempt.join_code());
    vor_test_fixtures::verify_join(&mut world.vaults[OWNER], joiner).unwrap();
    world.sync(OWNER, SERVER);
    assert!(members(&world.vaults[SERVER]).contains(&joiner));
    assert!(matches!(
        vor_test_fixtures::poll(&mut world.vaults[SERVER], &attempt, attempt.request()),
        Ok(vor_vault::pairing::AccessPoll::Granted(_))
    ));
}

/// The committer's role goes to the server and back: the owner names the
/// server, joins go through the server's invitations, and the owner names
/// itself again, takes the role with its own commit, and the server follows
/// and keeps no invitation.
#[test]
fn the_committer_role_moves_to_a_server_and_back() {
    let mut world = World::new(5601, 1);
    world.hand_to_server();
    assert!(world.vaults[OWNER]
        .create_invitation(&vor_test_fixtures::invitation_policy())
        .is_err());
    let invitation = world.vaults[SERVER]
        .create_invitation(&vor_test_fixtures::invitation_policy())
        .unwrap();
    assert_eq!(invitation.committer().device(), world.device(SERVER));

    let owner = world.device(OWNER);
    let epoch = world.vaults[OWNER].epoch();
    vor_test_fixtures::approve_in(
        &mut world.vaults[OWNER],
        &[vor_vault::approve::Ask::Committer(owner)],
    )
    .unwrap();
    assert_eq!(world.vaults[OWNER].epoch(), epoch.next().unwrap());
    assert_eq!(committer(&world.vaults[OWNER]), owner);
    world.sync(OWNER, SERVER);
    world.sync(OWNER, SERVER);
    assert_eq!(world.vaults[SERVER].epoch(), world.vaults[OWNER].epoch());
    assert_eq!(committer(&world.vaults[SERVER]), owner);
    assert!(world.vaults[SERVER]
        .access()
        .unwrap()
        .open_invitations()
        .is_err());
    world.sync(OWNER, 2);
    assert_eq!(committer(&world.vaults[2]), owner);

    // Joins go through the owner's device again.
    let joined = vor_test_fixtures::join_vault(
        &mut world.vaults[OWNER],
        MemberAccess::ReadWrite,
        &world.directory.path().join("again.db"),
        vor_test_fixtures::provider(5601, "again", &world.clock),
        vor_test_fixtures::provider(5601, "again-open", &world.clock),
    );
    assert!(members(&world.vaults[OWNER]).contains(&joined.device_id().unwrap()));
}

/// A world whose server is the vault's mailbox: the owner, then the
/// server admitted at the mailbox's level, then `relays` readers and
/// writers, every one at the owner's epoch.
fn mailbox_world(seed: u64, relays: usize) -> World {
    let directory = vor_test_fixtures::vault_directory();
    let clock = vor_test_fixtures::clock();
    let mut owner = vor_test_fixtures::owner_vault(
        &directory.path().join("0.db"),
        GROUP,
        vor_test_fixtures::provider(seed, "member-0", &clock),
    );
    let mut members: Vec<Vault> = (1..=1 + relays)
        .map(|i| {
            let access = if i == SERVER {
                MemberAccess::Mailbox
            } else {
                MemberAccess::ReadWrite
            };
            vor_test_fixtures::join_vault(
                &mut owner,
                access,
                &directory.path().join(format!("{i}.db")),
                vor_test_fixtures::provider(seed, &format!("member-{i}"), &clock),
                vor_test_fixtures::provider(seed, &format!("member-{i}-open"), &clock),
            )
        })
        .collect();
    for _ in 0..2 {
        for member in &mut members {
            vor_test_fixtures::sync(member, &mut owner).unwrap();
        }
    }
    let mut vaults = vec![owner];
    vaults.append(&mut members);
    World {
        directory,
        clock,
        seed,
        vaults,
        draws: Draws(seed),
    }
}

/// Whether `vault` holds the data keys to read the vault now.
fn reads(vault: &Vault) -> bool {
    vault.access().unwrap().reads_now()
}

/// What `vault` reads of the entry named `name`.
fn read(vault: &Vault, name: &str) -> Vec<Vec<u8>> {
    let name = vor_test_fixtures::clock::path(name);
    vault
        .access()
        .unwrap()
        .reveal_all_for_test()
        .unwrap()
        .into_iter()
        .filter(|version| *version.name() == name)
        .filter_map(|version| match version.content() {
            vor_core::vault::EntryContent::Value(value) => Some(value.as_bytes().to_vec()),
            vor_core::vault::EntryContent::Tombstone => None,
        })
        .collect()
}

/// The vault's mailbox, named committer, orders every change: a join, a
/// day of key refreshes, a reader's removal and a version limit, each once
/// and only with the owner's approval. After every step it reads nothing,
/// and every reader reads what the joiner wrote once the owner has synced.
#[test]
fn a_mailbox_committer_orders_every_change_and_opens_nothing() {
    for seed in [5701, 5702, 5703] {
        let mut world = mailbox_world(seed, 2);
        assert!(!reads(&world.vaults[SERVER]));
        world.hand_to_server();
        assert!(!reads(&world.vaults[SERVER]));

        // A join through the mailbox's invitation, approved by the owner.
        let attempt = vor_test_fixtures::invited_attempt(
            &mut world.vaults[SERVER],
            &vor_test_fixtures::policy(MemberAccess::ReadWrite),
            vor_test_fixtures::provider(seed, "joiner", &world.clock),
        );
        let _ = vor_test_fixtures::poll(&mut world.vaults[SERVER], &attempt, attempt.request());
        let epoch = world.vaults[SERVER].epoch();
        world.sync(OWNER, SERVER);
        vor_test_fixtures::verify_join(&mut world.vaults[OWNER], attempt.device_id()).unwrap();
        world.sync(OWNER, SERVER);
        assert_eq!(world.vaults[SERVER].epoch(), epoch.next().unwrap());
        world.sync(OWNER, SERVER);
        assert_eq!(world.vaults[SERVER].epoch(), epoch.next().unwrap());
        assert!(!reads(&world.vaults[SERVER]));
        let vor_vault::pairing::AccessPoll::Granted(grant) =
            vor_test_fixtures::poll(&mut world.vaults[SERVER], &attempt, attempt.request())
                .unwrap()
        else {
            panic!("the mailbox answers with the grant");
        };
        world
            .vaults
            .push(admitted(&world, attempt, &grant, "joined"));
        let joiner = world.vaults.len() - 1;
        world.catch_up();
        world.sync(OWNER, SERVER);
        world.sync(joiner, SERVER);
        assert!(reads(&world.vaults[joiner]), "seed {seed}");

        // A day of key refreshes changes no one's keys.
        assert!(world.clock.advance(Duration::from_hours(24)));
        for slot in [OWNER, 2, 3, joiner] {
            world.sync(slot, SERVER);
        }
        world.catch_up();
        assert!(!reads(&world.vaults[SERVER]));

        // The joiner writes; a reader is removed.
        world.vaults[joiner]
            .write(
                &vor_test_fixtures::clock::path("joined"),
                vor_core::vault::EntryContent::Value(
                    vor_core::vault::EntryValue::new(b"from the joiner".to_vec()).unwrap(),
                ),
                &std::collections::BTreeSet::new(),
            )
            .unwrap();
        world.catch_up();
        let target = world.device(3);
        let request = world.vaults[2].request_removal(target).unwrap();
        world.sync(2, SERVER);
        world.sync(OWNER, SERVER);
        vor_test_fixtures::approve_in(
            &mut world.vaults[OWNER],
            &[vor_vault::approve::Ask::Removal(request)],
        )
        .unwrap();
        let epoch = world.vaults[SERVER].epoch();
        world.sync(OWNER, SERVER);
        assert_eq!(world.vaults[SERVER].epoch(), epoch.next().unwrap());
        assert!(!members(&world.vaults[SERVER]).contains(&target));
        assert!(!reads(&world.vaults[SERVER]));
        world.sync(OWNER, SERVER);
        for slot in [2, joiner] {
            world.sync(slot, SERVER);
            world.sync(slot, SERVER);
        }

        // A version limit, approved by the owner, applied by the mailbox.
        vor_test_fixtures::approve_in(
            &mut world.vaults[OWNER],
            &[vor_vault::approve::Ask::Settings(
                vor_crypto::approvals::SettingsChange::VersionLimit(
                    vor_crypto::VersionLimit::AtMost(std::num::NonZeroU16::new(4).unwrap()),
                ),
            )],
        )
        .unwrap();
        let epoch = world.vaults[SERVER].epoch();
        world.sync(OWNER, SERVER);
        assert_eq!(world.vaults[SERVER].epoch(), epoch.next().unwrap());
        assert!(!reads(&world.vaults[SERVER]));
        world.sync(OWNER, SERVER);
        for slot in [2, joiner] {
            world.sync(slot, SERVER);
            world.sync(slot, SERVER);
        }

        for slot in [OWNER, 2, joiner] {
            assert_eq!(
                read(&world.vaults[slot], "joined"),
                [b"from the joiner".to_vec()],
                "seed {seed}: slot {slot}"
            );
        }
        assert!(!reads(&world.vaults[SERVER]));
    }
}

/// With the mailbox as committer, what the version limit calls due leaves
/// every device once the owner approves, even after the owner's own device
/// erased it from itself first: the mailbox, which reads nothing and keeps
/// what is due, asks for each version, and the owner signs its prune from
/// what the erased version left behind on its device.
#[test]
fn a_mailbox_committers_asks_prune_what_the_owner_already_erased() {
    for seed in [5601, 5602, 5603] {
        let clock = vor_test_fixtures::clock();
        let provider = |label: &str| vor_test_fixtures::provider(seed, label, &clock);
        let directory = vor_test_fixtures::vault_directory();
        let mut owner = vor_test_fixtures::owner_vault(
            &directory.path().join("owner.db"),
            GROUP,
            provider("owner"),
        );
        let mut writer = vor_test_fixtures::join_vault(
            &mut owner,
            MemberAccess::ReadWrite,
            &directory.path().join("writer.db"),
            provider("writer"),
            provider("writer-open"),
        );
        let mailbox_path = directory.path().join("mailbox.db");
        let mut mailbox = vor_test_fixtures::join_vault(
            &mut owner,
            MemberAccess::Mailbox,
            &mailbox_path,
            provider("mailbox"),
            provider("mailbox-open"),
        );
        let mailbox_device = mailbox.device_id().unwrap();
        for _ in 0..2 {
            vor_test_fixtures::sync(&mut writer, &mut owner).unwrap();
        }
        vor_test_fixtures::approve_in(
            &mut owner,
            &[vor_vault::approve::Ask::Committer(mailbox_device)],
        )
        .unwrap();
        let limit = vor_crypto::VersionLimit::AtMost(std::num::NonZeroU16::MIN);
        vor_test_fixtures::approve_in(
            &mut owner,
            &[vor_vault::approve::Ask::Settings(
                vor_crypto::approvals::SettingsChange::VersionLimit(limit),
            )],
        )
        .unwrap();
        sync_mailbox_readers(&mut owner, &mut writer, &mut mailbox);
        assert_eq!(committer(&owner), mailbox_device);
        assert_eq!(owner.access().unwrap().version_limit(), limit);
        let name = vor_test_fixtures::clock::path("Bank");
        let mut current = std::collections::BTreeSet::new();
        for byte in 0..3 {
            let written = writer
                .write(&name, vor_test_fixtures::value(byte), &current)
                .unwrap();
            current = [written].into();
        }
        sync_mailbox_readers(&mut owner, &mut writer, &mut mailbox);
        // An exchange after the replacements completes, so each device may
        // erase what the limit leaves over.
        assert!(clock.advance(Duration::from_secs(1)));
        sync_mailbox_readers(&mut owner, &mut writer, &mut mailbox);
        owner.settle_history().unwrap();
        let history = owner.access().unwrap().history(&name).unwrap();
        assert_eq!(
            history.versions.len(),
            1,
            "seed {seed}: the owner erased its own copies"
        );
        assert_eq!(history.erased, 2, "seed {seed}");
        assert_eq!(
            kept_rows(&mailbox_path),
            3,
            "seed {seed}: the committer keeps what is due"
        );
        assert_eq!(
            owner.access().unwrap().prunes_due().unwrap(),
            2,
            "seed {seed}"
        );
        verify_mailbox_prune_export(&mailbox, &owner);
        vor_test_fixtures::approve_in(&mut owner, &[vor_vault::approve::Ask::DuePrunes]).unwrap();
        sync_mailbox_readers(&mut owner, &mut writer, &mut mailbox);
        assert_eq!(
            kept_rows(&mailbox_path),
            1,
            "seed {seed}: the approved prunes left the mailbox"
        );
        assert_eq!(
            owner.access().unwrap().history(&name).unwrap().removed,
            2,
            "seed {seed}"
        );
        let writer_history = writer.access().unwrap().history(&name).unwrap();
        assert_eq!(writer_history.versions.len(), 1);
        assert_eq!(
            owner.access().unwrap().prunes_due().unwrap(),
            0,
            "seed {seed}"
        );
    }
}

fn verify_mailbox_prune_export(mailbox: &Vault, owner: &Vault) {
    // The mailbox exports ciphertext for an offline authority despite having
    // no data key. A byte budget must never silently truncate that evidence.
    assert!(!reads(mailbox));
    let requests = mailbox.unapproved_prune_requests().unwrap();
    assert_eq!(requests.len(), 1);
    let request = &requests[0];
    let (versions, prunes) = mailbox.prune_history(request, 1024 * 1024).unwrap();
    assert_eq!(versions.len(), 3);
    assert_eq!(prunes.len(), 0);
    let bytes = versions.iter().map(|version| version.encode().len()).sum();
    assert!(mailbox.prune_history(request, bytes).is_ok());
    assert!(mailbox.prune_history(request, bytes - 1).is_err());
    assert!(mailbox.prune_history(request, 0).is_err());
    mailbox
        .attest_prune_history(request, &versions, &prunes)
        .unwrap()
        .verify(
            &owner.policy_checkpoint(),
            request.clone(),
            versions,
            prunes,
        )
        .unwrap();
    assert!(!reads(mailbox));
}

fn sync_mailbox_readers(owner: &mut Vault, writer: &mut Vault, mailbox: &mut Vault) {
    for _ in 0..3 {
        vor_test_fixtures::sync(owner, mailbox).unwrap();
        vor_test_fixtures::sync(writer, mailbox).unwrap();
    }
}

/// A mailbox cannot turn a removed writer's signatures into current write
/// authority. Its offline prune export needs corroboration once that writer
/// leaves, even when these particular bytes really were stored before removal.
#[test]
fn a_mailbox_cannot_vouch_for_removed_author_history() {
    let mut world = mailbox_world(5604, 1);
    world.hand_to_server();
    let limit = vor_crypto::VersionLimit::AtMost(std::num::NonZeroU16::MIN);
    vor_test_fixtures::approve_in(
        &mut world.vaults[OWNER],
        &[vor_vault::approve::Ask::Settings(
            vor_crypto::approvals::SettingsChange::VersionLimit(limit),
        )],
    )
    .unwrap();
    world.sync(OWNER, SERVER);
    world.catch_up();
    let name = vor_test_fixtures::clock::path("Bank");
    let mut current = std::collections::BTreeSet::new();
    for byte in 0..3 {
        current = [world.vaults[2]
            .write(&name, vor_test_fixtures::value(byte), &current)
            .unwrap()]
        .into();
    }
    world.catch_up();
    world.sync(OWNER, SERVER);
    verify_mailbox_prune_export(&world.vaults[SERVER], &world.vaults[OWNER]);

    let leaving = world.device(2);
    let request = world.vaults[OWNER].request_removal(leaving).unwrap();
    world.sync(OWNER, SERVER);
    world.sync(OWNER, SERVER);
    vor_test_fixtures::approve_in(
        &mut world.vaults[OWNER],
        &[vor_vault::approve::Ask::Removal(request)],
    )
    .unwrap();
    world.sync(OWNER, SERVER);
    world.sync(OWNER, SERVER);
    assert!(!members(&world.vaults[SERVER]).contains(&leaving));
    let requests = world.vaults[SERVER].unapproved_prune_requests().unwrap();
    assert_eq!(requests.len(), 1);
    let (versions, prunes) = world.vaults[SERVER]
        .prune_history(&requests[0], 1024 * 1024)
        .unwrap();
    assert_eq!(versions.len(), 3);
    let result = world.vaults[SERVER]
        .attest_prune_history(&requests[0], &versions, &prunes)
        .unwrap()
        .verify(
            &world.vaults[OWNER].policy_checkpoint(),
            requests[0].clone(),
            versions.clone(),
            prunes.clone(),
        );
    assert!(matches!(
        result,
        Err(vor_crypto::CryptoError::InvalidPermissions)
    ));
    // A current writer can export these exact bytes under its own identity;
    // the mailbox's committer role grants it no such extra capability.
    let evidence = world.vaults[OWNER]
        .attest_prune_history(&requests[0], &versions, &prunes)
        .unwrap()
        .verify(
            &world.vaults[OWNER].policy_checkpoint(),
            requests[0].clone(),
            versions,
            prunes,
        )
        .unwrap();
    assert_eq!(evidence.versions().len(), 3);
    assert!(!reads(&world.vaults[SERVER]));
    assert_eq!(kept_rows(&world.directory.path().join("1.db")), 3);
}

/// How many versions the vault at `path` keeps, read from its rows.
fn kept_rows(path: &std::path::Path) -> i64 {
    vor_vault::raw_store_for_test(path, vor_test_fixtures::test_master_key(), GROUP)
        .unwrap()
        .query_row("SELECT COUNT(*) FROM entries", [], |row| row.get(0))
        .unwrap()
}

/// Leaving uses the same owner-approved removal as removing another device.
/// Reopening the departed device's old credentials must not restore admission.
#[test]
fn a_member_requests_its_own_removal_through_a_mailbox_and_cannot_return_with_old_keys() {
    for seed in [6101, 6102, 6103] {
        let mut world = mailbox_world(seed, 1);
        world.hand_to_server();
        let leaving = world.device(2);
        let server = world.device(SERVER);
        assert!(world.vaults[SERVER].request_removal(server).is_err());
        let request = world.vaults[2].request_removal(leaving).unwrap();
        assert_eq!(world.vaults[2].request_removal(leaving).unwrap(), request);
        world.sync(2, SERVER);
        let before = world.vaults[SERVER].epoch();
        // Delivery and retries alone never bypass the owner's approval.
        for _ in 0..3 {
            world.sync(2, SERVER);
            assert_eq!(world.vaults[SERVER].epoch(), before);
            assert!(members(&world.vaults[SERVER]).contains(&leaving));
        }
        world.sync(OWNER, SERVER);
        assert!(matches!(
            awaiting(&world.vaults[OWNER])[..],
            [Asked::Removal { id, device, .. }] if id == request && device == leaving
        ));
        vor_test_fixtures::approve_in(
            &mut world.vaults[OWNER],
            &[vor_vault::approve::Ask::Removal(request)],
        )
        .unwrap();
        world.sync(OWNER, SERVER);
        world.sync(OWNER, SERVER);
        assert_eq!(world.vaults[SERVER].epoch(), before.next().unwrap());
        assert!(!members(&world.vaults[SERVER]).contains(&leaving));
        assert!(!members(&world.vaults[OWNER]).contains(&leaving));
        assert!(
            !reads(&world.vaults[SERVER]),
            "the mailbox gains no read keys"
        );

        // The leaving device never receives a new key or removal commit here.
        // Its stored state therefore models credentials retained before departure.
        drop(world.vaults.pop().unwrap());
        let mut old = Vault::open(
            &world.directory.path().join("2.db"),
            GROUP,
            vor_test_fixtures::test_master_key_arc(),
            vor_test_fixtures::provider(seed, "departed-reopen", &world.clock),
        )
        .unwrap();
        assert_eq!(old.device_id().unwrap(), leaving);
        for peer in &mut world.vaults {
            assert!(Link::open(&mut old, peer).is_err());
        }

        // Returning is a fresh admission, with a new identity and explicit approval.
        let attempt = vor_test_fixtures::invited_attempt(
            &mut world.vaults[SERVER],
            &vor_test_fixtures::policy(MemberAccess::ReadWrite),
            vor_test_fixtures::provider(seed, "returning-invitation", &world.clock),
        );
        let returning = attempt.device_id();
        assert_ne!(returning, leaving);
        assert!(matches!(
            vor_test_fixtures::poll(&mut world.vaults[SERVER], &attempt, attempt.request()),
            Ok(vor_vault::pairing::AccessPoll::AwaitingVerification)
        ));
        world.sync(OWNER, SERVER);
        vor_test_fixtures::verify_join(&mut world.vaults[OWNER], returning).unwrap();
        world.sync(OWNER, SERVER);
        let vor_vault::pairing::AccessPoll::Granted(grant) =
            vor_test_fixtures::poll(&mut world.vaults[SERVER], &attempt, attempt.request())
                .unwrap()
        else {
            panic!("the fresh invitation was approved");
        };
        let mut joined = admitted(&world, attempt, &grant, "returned");
        vor_test_fixtures::sync(&mut joined, &mut world.vaults[SERVER]).unwrap();
        assert!(members(&world.vaults[SERVER]).contains(&returning));
        assert!(!members(&world.vaults[SERVER]).contains(&leaving));
        assert!(Link::open(&mut old, &mut world.vaults[SERVER]).is_err());
    }
}
