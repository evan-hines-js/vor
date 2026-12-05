use vor_crypto::Provider;
use vor_gossip::goal::{self, GoalEnd, Status, Target};
use vor_gossip::pairing::{poll_access, AccessError, PollOutcome};
use vor_gossip::services::{ServiceClass, ServiceSet};
use vor_onion::{DialPort, MockNetwork, StallRule, SyncDial};
use vor_vault::{
    connection::PeerFrame,
    local::{LocalVault, LocalVaultStatus},
    pairing::AccessPoll,
};
#[path = "support/join.rs"]
mod join;
use join::{answer_join, first_message, receive};
use std::{sync::Arc, time::Duration};
use tokio::sync::Mutex;

#[tokio::test(start_paused = true)]
async fn a_stall_and_a_lost_reply_reuse_one_durable_request() {
    let dir = vor_test_fixtures::vault_directory();
    let key = vor_test_fixtures::test_master_key_arc();
    let mut owner = LocalVault::create(
        &dir.path().join("owner.db"),
        key.clone(),
        vor_test_fixtures::authority_root(),
        vor_test_fixtures::provider(1, "access-poll", &vor_test_fixtures::clock()),
    )
    .unwrap();
    let joiner = invited_joiner(
        &mut owner,
        &dir.path().join("joiner.db"),
        key.clone(),
        vor_test_fixtures::provider(2, "access-poll", &vor_test_fixtures::clock()),
    );
    let request = joiner.view().joining().unwrap().request().clone();
    let owner = Arc::new(Mutex::new(owner));
    let joiner = Arc::new(Mutex::new(joiner));
    let network = MockNetwork::new();
    let server = hosting(&network, &*owner.lock().await);
    let client = network.dial_port(0);
    let rule = StallRule::new(Duration::from_secs(5));
    let stalled = async {
        let (stream, _) = server.accept(ServiceClass::Invitation).await.unwrap();
        tokio::time::sleep(Duration::from_secs(10)).await;
        drop(stream);
    };
    let (result, ()) = tokio::join!(poll_access(&joiner, client.as_ref(), rule), stalled);
    assert!(matches!(result, Err(AccessError::Stalled(_))));
    {
        let local = joiner.lock().await;
        let view = local.view();
        assert_eq!(view.joining().unwrap().request().encode(), request.encode());
    }
    // The owner durably admits the request, then the reply is lost.
    let lose_reply = async {
        let (stream, arrival) = server.accept(ServiceClass::Invitation).await.unwrap();
        let (first, stream) = first_message(stream).await;
        let (admission, _, mut inbound, mut stream) = answer_join(
            &mut owner.lock().await.state().member().unwrap(),
            stream,
            &first,
            arrival,
        )
        .await;
        let PeerFrame::AccessRequest(submission) = receive(&mut stream, &mut inbound).await else {
            panic!("access request expected")
        };
        assert_eq!(submission.encode(), request.encode());
        let reply = owner
            .lock()
            .await
            .state()
            .member()
            .unwrap()
            .answer_access(&admission, &submission)
            .unwrap();
        assert!(matches!(reply, AccessPoll::AwaitingVerification));
        approve_join(&owner, &joiner).await;
        drop(stream);
    };
    let (result, ()) = tokio::join!(poll_access(&joiner, client.as_ref(), rule), lose_reply);
    assert!(result.is_err());
    assert_eq!(owner.lock().await.view().member().unwrap().epoch().get(), 1);
    // Lose another connection after approval is durable, then restart the requester.
    let disconnect = async {
        let (stream, _) = server.accept(ServiceClass::Invitation).await.unwrap();
        drop(stream);
    };
    let (result, ()) = tokio::join!(poll_access(&joiner, client.as_ref(), rule), disconnect);
    assert!(result.is_err());
    {
        let mut local = joiner.lock().await;
        local.lock();
        local
            .state()
            .locked()
            .unwrap()
            .unlock(
                key,
                vor_test_fixtures::provider(3, "access-poll", &vor_test_fixtures::clock()),
            )
            .unwrap();
    }
    let respond = async {
        let (stream, arrival) = server.accept(ServiceClass::Invitation).await.unwrap();
        vor_gossip::serve(&owner, stream, arrival, rule)
            .await
            .unwrap();
    };
    let (result, ()) = tokio::join!(poll_access(&joiner, client.as_ref(), rule), respond);
    assert_eq!(result.unwrap(), PollOutcome::Joined);
    assert_eq!(joiner.lock().await.status(), LocalVaultStatus::Unlocked);
    assert_eq!(owner.lock().await.view().member().unwrap().epoch().get(), 1);
}

/// An access exchange is one frame each way: the joiner's request, then the
/// owner's reply, with nothing after either. A connection cut before the
/// reply installs nothing.
#[tokio::test(start_paused = true)]
async fn an_access_exchange_is_one_frame_each_way() {
    for (seed, cut) in [(41, false), (44, true)] {
        let dir = vor_test_fixtures::vault_directory();
        let key = vor_test_fixtures::test_master_key_arc();
        let mut owner = LocalVault::create(
            &dir.path().join("owner.db"),
            key.clone(),
            vor_test_fixtures::authority_root(),
            vor_test_fixtures::provider(seed, "access-poll", &vor_test_fixtures::clock()),
        )
        .unwrap();
        let joiner = invited_joiner(
            &mut owner,
            &dir.path().join("joiner.db"),
            key.clone(),
            vor_test_fixtures::provider(seed + 1, "access-poll", &vor_test_fixtures::clock()),
        );
        let owner = Arc::new(Mutex::new(owner));
        let joiner = Arc::new(Mutex::new(joiner));
        let network = MockNetwork::new();
        let server = hosting(&network, &*owner.lock().await);
        let client = network.dial_port(0);
        if !cut {
            approve_join(&owner, &joiner).await;
        }
        let scripted_owner = async {
            let (stream, arrival) = server.accept(ServiceClass::Invitation).await.unwrap();
            let (first, stream) = first_message(stream).await;
            let (admission, mut outbound, mut inbound, mut stream) = answer_join(
                &mut owner.lock().await.state().member().unwrap(),
                stream,
                &first,
                arrival,
            )
            .await;
            let PeerFrame::AccessRequest(submission) =
                vor_test_fixtures::received(&mut stream, &mut inbound)
                    .await
                    .unwrap()
                    .frame()
                    .unwrap()
            else {
                panic!("access request expected")
            };
            if cut {
                return None;
            }
            let answer = owner
                .lock()
                .await
                .state()
                .member()
                .unwrap()
                .answer_access(&admission, &submission)
                .unwrap();
            let reply = outbound.seal(&PeerFrame::AccessReply(answer)).unwrap();
            stream.send(reply.release().unwrap()).await.unwrap();
            Some(stream)
        };
        let rule = StallRule::new(Duration::from_secs(5));
        let (result, stream) =
            tokio::join!(poll_access(&joiner, client.as_ref(), rule), scripted_owner);
        if let Some(mut stream) = stream {
            assert_eq!(result.unwrap(), PollOutcome::Joined);
            assert!(
                stream.recv().await.is_err(),
                "the joiner sent nothing after its request"
            );
        } else {
            assert!(matches!(result, Err(AccessError::Protocol)), "{result:?}");
            assert_eq!(joiner.lock().await.status(), LocalVaultStatus::Joining);
        }
    }
}

/// A joining vault holding a invitation from `owner`.
fn invited_joiner(
    owner: &mut LocalVault,
    path: &std::path::Path,
    key: Arc<vor_keys::MasterKey>,
    provider: Provider,
) -> LocalVault {
    let invitation = owner
        .state()
        .member()
        .unwrap()
        .create_invitation(&vor_test_fixtures::policy(
            vor_core::vault::MemberAccess::ReadWrite,
        ))
        .unwrap();
    let attempt = vor_crypto::pairing::JoinAttempt::from_invitation(
        &invitation,
        vor_crypto::pairing::DispatchWindow::IMMEDIATE,
        vor_test_fixtures::test_master_key(),
        provider,
    )
    .unwrap();
    LocalVault::from_join_attempt(path, key, attempt).unwrap()
}

/// The transport keys `owner`'s roster entry carries, derived independently.
fn owner_keys(key: &vor_keys::MasterKey, owner: &LocalVault) -> vor_crypto::device::TransportKeys {
    vor_crypto::device::DeviceSecrets::derive(
        key,
        owner.group_id(),
        owner.view().member().unwrap().device_id().unwrap(),
    )
    .public()
}

/// The owner's services as its plan stands now, hosted on `network`.
fn hosting(network: &Arc<MockNetwork>, owner: &LocalVault) -> Arc<ServiceSet> {
    let set = ServiceSet::new(network.host_port(1), tokio::runtime::Handle::current());
    set.reconcile(
        &owner
            .view()
            .member()
            .unwrap()
            .access()
            .unwrap()
            .service_plan()
            .unwrap(),
    )
    .unwrap();
    set
}

#[tokio::test(start_paused = true)]
async fn locking_and_reopening_invalidates_an_in_flight_join_poll() {
    let dir = vor_test_fixtures::vault_directory();
    let key = vor_test_fixtures::test_master_key_arc();
    let mut owner = LocalVault::create(
        &dir.path().join("owner.db"),
        key.clone(),
        vor_test_fixtures::authority_root(),
        vor_test_fixtures::provider(11, "access-poll", &vor_test_fixtures::clock()),
    )
    .unwrap();
    let joiner = invited_joiner(
        &mut owner,
        &dir.path().join("joiner.db"),
        key.clone(),
        vor_test_fixtures::provider(12, "access-poll", &vor_test_fixtures::clock()),
    );
    let owner = Arc::new(Mutex::new(owner));
    let joiner = Arc::new(Mutex::new(joiner));
    let network = MockNetwork::new();
    let server = hosting(&network, &*owner.lock().await);
    let client = network.dial_port(0);
    let rule = StallRule::new(Duration::from_secs(5));
    let task = {
        let local = joiner.clone();
        let client = client.clone();
        tokio::spawn(async move { poll_access(&local, client.as_ref(), rule).await })
    };
    let (stream, arrival) = server.accept(ServiceClass::Invitation).await.unwrap();
    {
        let mut local = joiner.lock().await;
        local.lock();
        local
            .state()
            .locked()
            .unwrap()
            .unlock(
                key,
                vor_test_fixtures::provider(13, "access-poll", &vor_test_fixtures::clock()),
            )
            .unwrap();
    }
    // The expired lease stops the poll before it sends its request, so the
    // owner sees the connection close unanswered.
    assert!(vor_gossip::serve(&owner, stream, arrival, rule)
        .await
        .is_err());
    assert!(matches!(
        task.await.unwrap(),
        Err(AccessError::Local(
            vor_vault::local::LocalVaultError::SessionExpired
        ))
    ));
    assert_eq!(joiner.lock().await.status(), LocalVaultStatus::Joining);
    approve_join(&owner, &joiner).await;
    let respond = async {
        let (stream, arrival) = server.accept(ServiceClass::Invitation).await.unwrap();
        vor_gossip::serve(&owner, stream, arrival, rule)
            .await
            .unwrap();
    };
    let (result, ()) = tokio::join!(poll_access(&joiner, client.as_ref(), rule), respond);
    assert_eq!(result.unwrap(), PollOutcome::Joined);
}

#[tokio::test(start_paused = true)]
async fn invitation_proof_survives_lock_and_uses_the_same_access_transport() {
    use vor_crypto::pairing::JoinAttempt;
    let dir = vor_test_fixtures::vault_directory();
    let key = vor_test_fixtures::test_master_key_arc();
    let network = MockNetwork::new();
    let mut owner = LocalVault::create(
        &dir.path().join("owner.db"),
        key.clone(),
        vor_test_fixtures::authority_root(),
        vor_test_fixtures::provider(21, "access-poll", &vor_test_fixtures::clock()),
    )
    .unwrap();
    let invitation = owner
        .state()
        .member()
        .unwrap()
        .create_invitation(&vor_test_fixtures::policy(
            vor_core::vault::MemberAccess::ReadWrite,
        ))
        .unwrap();
    // The owner answers the invitation at its own address.
    let server = hosting(&network, &owner);
    let client = network.dial_port(0);
    let attempt = JoinAttempt::from_invitation(
        &invitation,
        vor_crypto::pairing::DispatchWindow::IMMEDIATE,
        vor_test_fixtures::test_master_key(),
        vor_test_fixtures::provider(22, "access-poll", &vor_test_fixtures::clock()),
    )
    .unwrap();
    let joiner =
        LocalVault::from_join_attempt(&dir.path().join("joiner.db"), key.clone(), attempt).unwrap();
    let saved = joiner.view().joining().unwrap().request().encode();
    let stale_lease = joiner.join_lease().unwrap();
    let path = joiner.path().to_owned();
    let group = joiner.group_id();
    drop(invitation);
    drop(joiner);
    let mut joiner = LocalVault::at(&path, group);
    joiner
        .state()
        .locked()
        .unwrap()
        .unlock(
            key.clone(),
            vor_test_fixtures::provider(23, "access-poll", &vor_test_fixtures::clock()),
        )
        .unwrap();
    assert_eq!(saved, joiner.view().joining().unwrap().request().encode());
    assert!(joiner.pending_coordinator_for(&stale_lease).is_err());
    let coordinator = joiner
        .pending_coordinator_for(&joiner.join_lease().unwrap())
        .unwrap();
    assert!(server.running().contains(&coordinator.address()));
    assert_eq!(
        coordinator.device(),
        owner.view().member().unwrap().device_id().unwrap()
    );
    assert_eq!(coordinator.noise(), owner_keys(&key, &owner).noise());
    let owner = Arc::new(Mutex::new(owner));
    let joiner = Arc::new(Mutex::new(joiner));
    let rule = StallRule::new(Duration::from_secs(5));
    approve_join(&owner, &joiner).await;
    let respond = async {
        let (stream, arrival) = server.accept(ServiceClass::Invitation).await.unwrap();
        vor_gossip::serve(&owner, stream, arrival, rule)
            .await
            .unwrap();
    };
    let (result, ()) = tokio::join!(poll_access(&joiner, client.as_ref(), rule), respond);
    assert_eq!(result.unwrap(), PollOutcome::Joined);
    assert_eq!(owner.lock().await.view().member().unwrap().epoch().get(), 1);
}

#[tokio::test(start_paused = true)]
async fn inbound_request_cannot_cross_a_lock_and_reopen() {
    use vor_gossip::{serve, vault::ExchangeError, ServeError};
    let dir = vor_test_fixtures::vault_directory();
    let key = vor_test_fixtures::test_master_key_arc();
    let mut owner = LocalVault::create(
        &dir.path().join("owner.db"),
        key.clone(),
        vor_test_fixtures::authority_root(),
        vor_test_fixtures::provider(31, "access-poll", &vor_test_fixtures::clock()),
    )
    .unwrap();
    let attempt = vor_test_fixtures::invitation_attempt(
        &mut owner.state().member().unwrap(),
        vor_test_fixtures::provider(34, "access-poll", &vor_test_fixtures::clock()),
    );
    let (hello, coordinator) = (attempt.hello(), attempt.coordinator().clone());
    let network = MockNetwork::new();
    let server = hosting(&network, &owner);
    let address = owner
        .view()
        .member()
        .unwrap()
        .access()
        .unwrap()
        .service_plan()
        .unwrap()
        .services()
        .into_iter()
        .find(|service| {
            matches!(
                service.service(),
                vor_vault::plan::PlannedService::Invitation(_)
            )
        })
        .unwrap()
        .secret()
        .address();
    let owner = Arc::new(Mutex::new(owner));
    let outgoing = network
        .dial_port(0)
        .sync(
            address,
            &vor_crypto::onion::DiscoverySecret::from_seed(&[31; 32]),
        )
        .await
        .unwrap();
    let (incoming, arrival) = server.accept(ServiceClass::Invitation).await.unwrap();
    let (result, ()) = tokio::join!(
        serve(&owner, incoming, arrival, StallRule::default()),
        async {
            let mut local = owner.lock().await;
            local.lock();
            local
                .state()
                .locked()
                .unwrap()
                .unlock(
                    key,
                    vor_test_fixtures::provider(33, "access-poll", &vor_test_fixtures::clock()),
                )
                .unwrap();
            drop(local);
            let (first, _) = vor_crypto::noise::initiate(
                &vor_crypto::noise::NoiseKey::from_secret(&[32; 32]),
                coordinator.noise(),
                coordinator.responder(),
                &hello,
                [33; 32],
            )
            .unwrap();
            outgoing.send(first).await.unwrap();
        }
    );
    assert!(
        matches!(
            result,
            Err(ServeError::Exchange(ExchangeError::Local(
                vor_vault::local::LocalVaultError::SessionExpired
            )))
        ),
        "{result:?}"
    );
    assert!(owner
        .lock()
        .await
        .view()
        .member()
        .unwrap()
        .access()
        .unwrap()
        .access_requests()
        .unwrap()
        .is_empty());
}

#[tokio::test(start_paused = true)]
async fn scheduled_scan_survives_restart_and_does_not_dial_early() {
    use vor_crypto::pairing::{DispatchWindow, JoinAttempt};
    let dir = vor_test_fixtures::vault_directory();
    let key = vor_test_fixtures::test_master_key_arc();
    let mut owner = LocalVault::create(
        &dir.path().join("owner.db"),
        key.clone(),
        vor_test_fixtures::authority_root(),
        vor_test_fixtures::provider(90, "access-poll", &vor_test_fixtures::clock()),
    )
    .unwrap();
    let network = MockNetwork::new();
    let invite = owner
        .state()
        .member()
        .unwrap()
        .create_invitation(&vor_test_fixtures::policy(
            vor_core::vault::MemberAccess::ReadWrite,
        ))
        .unwrap();
    let server = hosting(&network, &owner);
    let client = network.dial_port(0);
    let clock = vor_test_fixtures::clock();
    let make = |seed| vor_test_fixtures::provider(seed, "scheduled-scan", &clock);
    let attempt = JoinAttempt::from_invitation(
        &invite,
        DispatchWindow::within_seconds(30).unwrap(),
        vor_test_fixtures::test_master_key(),
        make(91),
    )
    .unwrap();
    let due = attempt.dispatch_at().as_secs();
    assert!(due > vor_test_fixtures::BASE_TIME && due < vor_test_fixtures::BASE_TIME + 30);
    let path = dir.path().join("joiner.db");
    let mut joiner = LocalVault::from_join_attempt(&path, key.clone(), attempt).unwrap();
    let request = joiner.view().joining().unwrap().request().encode();
    joiner.lock();
    joiner
        .state()
        .locked()
        .unwrap()
        .unlock(key, make(92))
        .unwrap();
    assert_eq!(request, joiner.view().joining().unwrap().request().encode());
    let joiner = Arc::new(Mutex::new(joiner));
    for _ in 0..3 {
        assert_eq!(
            poll_access(
                &joiner,
                client.as_ref(),
                StallRule::new(Duration::from_secs(1))
            )
            .await
            .unwrap(),
            PollOutcome::Scheduled {
                wait: Duration::from_secs(due - vor_test_fixtures::BASE_TIME)
            }
        );
        assert!(tokio::time::timeout(
            Duration::from_millis(1),
            server.accept(ServiceClass::Invitation)
        )
        .await
        .is_err());
    }
    clock.advance(Duration::from_secs(due - vor_test_fixtures::BASE_TIME));
    let owner = Arc::new(Mutex::new(owner));
    approve_join(&owner, &joiner).await;
    let (result, arrival) = tokio::join!(
        poll_access(
            &joiner,
            client.as_ref(),
            StallRule::new(Duration::from_secs(5))
        ),
        async {
            let (stream, arrival) = server.accept(ServiceClass::Invitation).await.unwrap();
            vor_gossip::serve(&owner, stream, arrival, vor_onion::StallRule::default()).await
        }
    );
    arrival.unwrap();
    assert_eq!(result.unwrap(), PollOutcome::Joined);
}

/// An access goal whose first poll is scheduled waits exactly until its
/// dispatch time by the joiner's own clock, then asks the owner.
#[tokio::test(start_paused = true)]
async fn an_access_goal_first_asks_at_its_dispatch_time() {
    use vor_crypto::pairing::{DispatchWindow, JoinAttempt};
    let dir = vor_test_fixtures::vault_directory();
    let key = vor_test_fixtures::test_master_key_arc();
    let mut owner = LocalVault::create(
        &dir.path().join("owner.db"),
        key.clone(),
        vor_test_fixtures::authority_root(),
        vor_test_fixtures::provider(110, "access-poll", &vor_test_fixtures::clock()),
    )
    .unwrap();
    let invite = owner
        .state()
        .member()
        .unwrap()
        .create_invitation(&vor_test_fixtures::policy(
            vor_core::vault::MemberAccess::ReadWrite,
        ))
        .unwrap();
    let clock = vor_test_fixtures::clock();
    let attempt = JoinAttempt::from_invitation(
        &invite,
        DispatchWindow::within_seconds(30).unwrap(),
        vor_test_fixtures::test_master_key(),
        vor_test_fixtures::provider(111, "dispatch-time", &clock),
    )
    .unwrap();
    let due = Duration::from_secs(attempt.dispatch_at().as_secs() - vor_test_fixtures::BASE_TIME);
    assert!(due > Duration::ZERO);
    let joiner = Arc::new(Mutex::new(
        LocalVault::from_join_attempt(&dir.path().join("joiner.db"), key, attempt).unwrap(),
    ));
    let network = MockNetwork::new();
    let server = hosting(&network, &owner);
    let client = network.dial_port(0);
    let owner = Arc::new(Mutex::new(owner));
    let rule = StallRule::new(Duration::from_secs(5));
    let start = tokio::time::Instant::now();
    // The joiner's wall clock reads whole second `k` from `k - 0.5` s to
    // `k + 0.5` s of runtime, so it shows each second when the runtime does.
    let wall_clock = async {
        tokio::time::sleep(Duration::from_millis(500)).await;
        loop {
            assert!(clock.advance(Duration::from_secs(1)));
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    };
    let owner_side = async {
        let (stream, arrival) = server.accept(ServiceClass::Invitation).await.unwrap();
        let asked = start.elapsed();
        approve_join(&owner, &joiner).await;
        vor_gossip::serve(&owner, stream, arrival, rule)
            .await
            .unwrap();
        asked
    };
    let report = |_: Status| {};
    let (outcome, asked) = tokio::select! {
        ended = async {
            tokio::join!(
                Box::pin(goal::run(
                    &joiner,
                    client.as_ref(),
                    Target::Admission,
                    vor_onion::Reconnect::new(rule),
                    &report,
                    std::future::pending(),
                )),
                owner_side
            )
        } => ended,
        () = wall_clock => unreachable!("the wall clock runs until the goal ends"),
    };
    assert!(matches!(outcome, GoalEnd::Finished(_)), "{outcome:?}");
    assert_eq!(asked, due);
}

#[tokio::test(start_paused = true)]
async fn unsolicited_request_is_rejected_by_network_dispatch_without_durable_work() {
    let dir = vor_test_fixtures::vault_directory();
    let key = vor_test_fixtures::test_master_key_arc();
    let mut owner = LocalVault::create(
        &dir.path().join("owner.db"),
        key.clone(),
        vor_test_fixtures::authority_root(),
        vor_test_fixtures::provider(101, "access-poll", &vor_test_fixtures::clock()),
    )
    .unwrap();
    let joiner = invited_joiner(
        &mut owner,
        &dir.path().join("joiner.db"),
        key.clone(),
        vor_test_fixtures::provider(102, "access-poll", &vor_test_fixtures::clock()),
    );
    let network = MockNetwork::new();
    // A service that still runs when its invitation ends refuses the request.
    let server = hosting(&network, &owner);
    // The owner revokes the unused invitation; the request is now unsolicited.
    let invitation = joiner.view().joining().unwrap().request().invitation().id();
    owner
        .state()
        .member()
        .unwrap()
        .access_mut()
        .unwrap()
        .cancel_invitation(invitation)
        .unwrap();
    let owner = Arc::new(Mutex::new(owner));
    let joiner = Arc::new(Mutex::new(joiner));
    let client = network.dial_port(0);
    for _ in 0..3 {
        let (received, arrival) = tokio::join!(
            poll_access(
                &joiner,
                client.as_ref(),
                StallRule::new(Duration::from_secs(5))
            ),
            async {
                let (stream, arrival) = server.accept(ServiceClass::Invitation).await.unwrap();
                vor_gossip::serve(&owner, stream, arrival, vor_onion::StallRule::default()).await
            }
        );
        assert!(received.is_err());
        assert!(arrival.is_err());
        let mut local = owner.lock().await;
        assert!(local
            .view()
            .member()
            .unwrap()
            .access()
            .unwrap()
            .access_requests()
            .unwrap()
            .is_empty());
        local.lock();
        local
            .state()
            .locked()
            .unwrap()
            .unlock(
                key.clone(),
                vor_test_fixtures::provider(103, "access-poll", &vor_test_fixtures::clock()),
            )
            .unwrap();
    }
}

/// One access goal outlasts a silent owner, a lost reply and a dropped
/// connection, then joins, without ever reporting an error.
#[tokio::test(start_paused = true)]
async fn one_access_goal_keeps_asking_through_failures_until_it_joins() {
    let dir = vor_test_fixtures::vault_directory();
    let key = vor_test_fixtures::test_master_key_arc();
    let mut owner = LocalVault::create(
        &dir.path().join("owner.db"),
        key.clone(),
        vor_test_fixtures::authority_root(),
        vor_test_fixtures::provider(41, "access-poll", &vor_test_fixtures::clock()),
    )
    .unwrap();
    let joiner = invited_joiner(
        &mut owner,
        &dir.path().join("joiner.db"),
        key,
        vor_test_fixtures::provider(42, "access-poll", &vor_test_fixtures::clock()),
    );
    let owner = Arc::new(Mutex::new(owner));
    let joiner = Arc::new(Mutex::new(joiner));
    let network = MockNetwork::new();
    let server = hosting(&network, &*owner.lock().await);
    let client = network.dial_port(0);
    let rule = StallRule::new(Duration::from_secs(5));
    let owner_side = async {
        // Silent until the joiner's connection stalls.
        let silent = server.accept(ServiceClass::Invitation).await.unwrap();
        // A dropped connection.
        drop(server.accept(ServiceClass::Invitation).await.unwrap());
        drop(silent);
        approve_join(&owner, &joiner).await;
        let (stream, arrival) = server.accept(ServiceClass::Invitation).await.unwrap();
        vor_gossip::serve(&owner, stream, arrival, rule)
            .await
            .unwrap();
    };
    let statuses = std::sync::Mutex::new(Vec::new());
    let report = |status| statuses.lock().unwrap().push(status);
    let (outcome, ()) = tokio::join!(
        Box::pin(goal::run(
            &joiner,
            client.as_ref(),
            Target::Admission,
            vor_onion::Reconnect::new(rule),
            &report,
            std::future::pending(),
        )),
        owner_side
    );
    assert!(matches!(outcome, GoalEnd::Finished(_)));
    assert_eq!(joiner.lock().await.status(), LocalVaultStatus::Unlocked);
    let statuses = statuses.into_inner().unwrap();
    assert!(
        matches!(
            statuses[..],
            [
                Status::Starting,
                Status::Asking { .. },
                Status::Done(GoalEnd::Finished(_))
            ]
        ),
        "{statuses:?}"
    );
}

/// A joiner asking a full vault's owner ends its goal with the owner's plain
/// refusal instead of asking again.
#[tokio::test(start_paused = true)]
async fn a_full_vault_refuses_the_joiner_plainly() {
    let dir = vor_test_fixtures::vault_directory();
    let key = vor_test_fixtures::test_master_key_arc();
    let clock = vor_test_fixtures::clock();
    let mut owner = LocalVault::create(
        &dir.path().join("owner.db"),
        key.clone(),
        vor_test_fixtures::authority_root(),
        vor_test_fixtures::provider(51, "access-poll", &clock),
    )
    .unwrap();
    for index in 0..vor_crypto::MAX_MEMBERS - 1 {
        let mut engine = owner.state().member().unwrap();
        let attempt = vor_test_fixtures::invitation_attempt(
            &mut engine,
            vor_test_fixtures::provider(600 + index as u64, "access-poll", &clock),
        );
        let joined = vor_test_fixtures::admit_attempt(&mut engine, &attempt);
        // Meeting the owner ends the member's invitation and frees its slot.
        vor_test_fixtures::meet(&mut engine, &joined);
    }
    let joiner = invited_joiner(
        &mut owner,
        &dir.path().join("joiner.db"),
        key,
        vor_test_fixtures::provider(52, "access-poll", &vor_test_fixtures::clock()),
    );
    let owner = Arc::new(Mutex::new(owner));
    let joiner = Arc::new(Mutex::new(joiner));
    let network = MockNetwork::new();
    let server = hosting(&network, &*owner.lock().await);
    let client = network.dial_port(0);
    let rule = StallRule::new(Duration::from_secs(5));
    let owner_side = async {
        let (stream, arrival) = server.accept(ServiceClass::Invitation).await.unwrap();
        vor_gossip::serve(&owner, stream, arrival, rule)
            .await
            .unwrap();
    };
    let (outcome, ()) = tokio::join!(
        Box::pin(goal::run(
            &joiner,
            client.as_ref(),
            Target::Admission,
            vor_onion::Reconnect::new(rule),
            &|_| {},
            std::future::pending(),
        )),
        owner_side
    );
    assert_eq!(outcome, GoalEnd::Full);
    assert_eq!(joiner.lock().await.status(), LocalVaultStatus::Joining);
}

/// A joiner whose invitation's signed expiry passed on its own clock hears
/// plainly that it ended, with no owner online, and its goal ends there.
#[tokio::test(start_paused = true)]
async fn a_joiner_sees_its_invitation_expire_with_no_owner_online() {
    let dir = vor_test_fixtures::vault_directory();
    let key = vor_test_fixtures::test_master_key_arc();
    let clock = vor_test_fixtures::clock();
    let mut owner = LocalVault::create(
        &dir.path().join("owner.db"),
        key.clone(),
        vor_test_fixtures::authority_root(),
        vor_test_fixtures::provider(81, "access-poll", &clock),
    )
    .unwrap();
    let joiner = invited_joiner(
        &mut owner,
        &dir.path().join("joiner.db"),
        key,
        vor_test_fixtures::provider(82, "access-poll", &clock),
    );
    drop(owner);
    let joiner = Arc::new(Mutex::new(joiner));
    // Nothing hosts the owner's invitation address.
    let network = MockNetwork::new();
    let client = network.dial_port(0);
    let rule = StallRule::new(Duration::from_secs(5));
    assert!(clock.advance(Duration::from_secs(
        vor_crypto::pairing::INVITATION_LIFETIME_SECONDS
    )));
    let error = poll_access(&joiner, client.as_ref(), rule)
        .await
        .unwrap_err();
    assert!(matches!(error, AccessError::Ended), "{error:?}");
    assert_eq!(error.to_string(), "This invitation has ended.");
    let outcome = Box::pin(goal::run(
        &joiner,
        client.as_ref(),
        Target::Admission,
        vor_onion::Reconnect::new(rule),
        &|_| {},
        std::future::pending(),
    ))
    .await;
    assert_eq!(outcome, GoalEnd::Ended);
    assert_eq!(joiner.lock().await.status(), LocalVaultStatus::Joining);
}

/// A joiner whose bound invitation the owner cancelled hears exactly
/// that it ended, on the invitation's own service, and its goal ends there
/// instead of asking again and again.
#[tokio::test(start_paused = true)]
async fn a_joiner_hears_that_its_invitation_ended_and_stops_asking() {
    let dir = vor_test_fixtures::vault_directory();
    let key = vor_test_fixtures::test_master_key_arc();
    let clock = vor_test_fixtures::clock();
    let mut owner = LocalVault::create(
        &dir.path().join("owner.db"),
        key.clone(),
        vor_test_fixtures::authority_root(),
        vor_test_fixtures::provider(71, "access-poll", &clock),
    )
    .unwrap();
    let invitation = owner
        .state()
        .member()
        .unwrap()
        .create_invitation(&vor_test_fixtures::policy(
            vor_core::vault::MemberAccess::ReadOnly,
        ))
        .unwrap();
    let attempt = vor_crypto::pairing::JoinAttempt::from_invitation(
        &invitation,
        vor_crypto::pairing::DispatchWindow::IMMEDIATE,
        vor_test_fixtures::test_master_key(),
        vor_test_fixtures::provider(72, "access-poll", &clock),
    )
    .unwrap();
    let joiner =
        LocalVault::from_join_attempt(&dir.path().join("joiner.db"), key, attempt).unwrap();
    let owner = Arc::new(Mutex::new(owner));
    let joiner = Arc::new(Mutex::new(joiner));
    let network = MockNetwork::new();
    let server = hosting(&network, &*owner.lock().await);
    let client = network.dial_port(0);
    let rule = StallRule::new(Duration::from_secs(5));
    let serving = {
        let (owner, server) = (owner.clone(), server.clone());
        tokio::spawn(async move {
            loop {
                let (stream, arrival) = server.accept(ServiceClass::Invitation).await.unwrap();
                let _ = vor_gossip::serve(&owner, stream, arrival, rule).await;
            }
        })
    };
    // Binding a request does not admit it. The owner can cancel it while
    // it waits for code verification, and the joiner must stop retrying.
    assert!(matches!(
        poll_access(&joiner, client.as_ref(), rule).await.unwrap(),
        PollOutcome::AwaitingVerification
    ));
    {
        let mut owner = owner.lock().await;
        owner
            .state()
            .member()
            .unwrap()
            .access_mut()
            .unwrap()
            .cancel_invitation(invitation.id())
            .unwrap();
        server
            .reconcile(
                &owner
                    .view()
                    .member()
                    .unwrap()
                    .access()
                    .unwrap()
                    .service_plan()
                    .unwrap(),
            )
            .unwrap();
    }
    let error = poll_access(&joiner, client.as_ref(), rule)
        .await
        .unwrap_err();
    assert!(matches!(error, AccessError::Ended), "{error:?}");
    assert_eq!(error.to_string(), "This invitation has ended.");
    let outcome = Box::pin(goal::run(
        &joiner,
        client.as_ref(),
        Target::Admission,
        vor_onion::Reconnect::new(rule),
        &|_| {},
        std::future::pending(),
    ))
    .await;
    assert_eq!(outcome, GoalEnd::Ended);
    serving.abort();
    assert_eq!(joiner.lock().await.status(), LocalVaultStatus::Joining);
}

/// A joiner whose own store cannot install the owner's grant ends its goal
/// with that local failure instead of asking the owner again forever.
#[tokio::test(start_paused = true)]
async fn a_local_failure_ends_the_access_goal_instead_of_asking_again() {
    use vor_test_fixtures::faults::{raw_store, FaultPoint};
    let dir = vor_test_fixtures::vault_directory();
    let key = vor_test_fixtures::test_master_key_arc();
    let mut owner = LocalVault::create(
        &dir.path().join("owner.db"),
        key.clone(),
        vor_test_fixtures::authority_root(),
        vor_test_fixtures::provider(61, "access-poll", &vor_test_fixtures::clock()),
    )
    .unwrap();
    let joiner_path = dir.path().join("joiner.db");
    let joiner = invited_joiner(
        &mut owner,
        &joiner_path,
        key.clone(),
        vor_test_fixtures::provider(62, "access-poll", &vor_test_fixtures::clock()),
    );
    let fault = raw_store(&joiner_path, &key, owner.group_id()).unwrap();
    FaultPoint::MembershipState.arm(&fault).unwrap();
    let owner = Arc::new(Mutex::new(owner));
    let joiner = Arc::new(Mutex::new(joiner));
    approve_join(&owner, &joiner).await;
    let network = MockNetwork::new();
    let server = hosting(&network, &*owner.lock().await);
    let client = network.dial_port(0);
    let rule = StallRule::new(Duration::from_secs(5));
    let owner_side = async {
        for _ in 0..3 {
            let (stream, arrival) = server.accept(ServiceClass::Invitation).await.unwrap();
            let _ = vor_gossip::serve(&owner, stream, arrival, rule).await;
        }
        panic!("the joiner asked again after its own store failed");
    };
    let outcome = tokio::select! {
        outcome = goal::run(
            &joiner,
            client.as_ref(),
            Target::Admission,
            vor_onion::Reconnect::new(rule),
            &|_| {},
            std::future::pending(),
        ) => outcome,
        () = owner_side => unreachable!(),
    };
    assert_eq!(outcome, GoalEnd::LocalFailure);
    assert_eq!(joiner.lock().await.status(), LocalVaultStatus::Joining);
}

/// Dials through `inner`, noting when each dial starts.
struct Noting {
    inner: Arc<vor_onion::MockDial>,
    opened: std::sync::Mutex<Vec<tokio::time::Instant>>,
}
#[async_trait::async_trait]
impl DialPort for Noting {
    async fn open(
        &self,
        peer: vor_ids::OnionAddress,
        port: vor_onion::ServicePort,
        discovery: vor_onion::ClientDiscovery<'_>,
    ) -> Result<vor_onion::egress::OutboundStream, vor_onion::TransportError> {
        self.opened
            .lock()
            .unwrap()
            .push(tokio::time::Instant::now());
        assert!(
            matches!(discovery, vor_onion::ClientDiscovery::Open),
            "invitation retries must carry no discovery credential"
        );
        self.inner.open(peer, port, discovery).await
    }
    async fn closed(&self) {
        self.inner.closed().await;
    }
}

/// After a long outage, a reply from the owner starts the joiner's pacing
/// afresh: its next ask follows within the first pause, not the longest.
#[tokio::test(start_paused = true)]
async fn an_owner_reply_resets_the_access_goal_pacing() {
    let dir = vor_test_fixtures::vault_directory();
    let key = vor_test_fixtures::test_master_key_arc();
    let mut owner = LocalVault::create(
        &dir.path().join("owner.db"),
        key.clone(),
        vor_test_fixtures::authority_root(),
        vor_test_fixtures::provider(71, "access-poll", &vor_test_fixtures::clock()),
    )
    .unwrap();
    let joiner = invited_joiner(
        &mut owner,
        &dir.path().join("joiner.db"),
        key,
        vor_test_fixtures::provider(72, "access-poll", &vor_test_fixtures::clock()),
    );
    let owner = Arc::new(Mutex::new(owner));
    let joiner = Arc::new(Mutex::new(joiner));
    let network = MockNetwork::new();
    let client = Noting {
        inner: network.dial_port(0),
        opened: std::sync::Mutex::new(Vec::new()),
    };
    let rule = StallRule::new(Duration::from_secs(5));
    let owner_side = async {
        // A long outage: the joiner's pause grows to its longest.
        tokio::time::sleep(Duration::from_mins(15)).await;
        let server = hosting(&network, &*owner.lock().await);
        let (stream, arrival) = server.accept(ServiceClass::Invitation).await.unwrap();
        let (first, stream) = first_message(stream).await;
        let (_, mut outbound, mut inbound, mut stream) = answer_join(
            &mut owner.lock().await.state().member().unwrap(),
            stream,
            &first,
            arrival,
        )
        .await;
        let PeerFrame::AccessRequest(_) = receive(&mut stream, &mut inbound).await else {
            panic!("access request expected")
        };
        let reply = outbound
            .seal(&PeerFrame::AccessReply(AccessPoll::AwaitingVerification))
            .unwrap();
        stream.send(reply.release().unwrap()).await.unwrap();
        let answered = tokio::time::Instant::now();
        server.clear();
        tokio::time::sleep(vor_onion::Reconnect::LONGEST_PAUSE * 2).await;
        joiner.lock().await.lock();
        answered
    };
    let (outcome, answered) = tokio::join!(
        goal::run(
            &joiner,
            &client,
            Target::Admission,
            vor_onion::Reconnect::new(rule),
            &|_| {},
            std::future::pending(),
        ),
        owner_side
    );
    assert!(matches!(outcome, GoalEnd::SessionEnded(_)), "{outcome:?}");
    let opened = client.opened.into_inner().unwrap();
    assert!(opened.len() > 1);
    let next = opened
        .iter()
        .find(|at| **at > answered)
        .expect("the joiner asked again after the reply");
    assert!(
        next.duration_since(answered) <= vor_onion::Reconnect::FIRST_PAUSE * 2,
        "the next ask waited {:?} after the owner's reply",
        next.duration_since(answered)
    );
}

/// Test-person approval before exercising delivery of the resulting grant.
async fn approve_join(owner: &Arc<Mutex<LocalVault>>, joiner: &Arc<Mutex<LocalVault>>) {
    let mut owner = owner.lock().await;
    let mut joiner = joiner.lock().await;
    let lease = joiner.join_lease().unwrap();
    let grant =
        vor_test_fixtures::approve_local(&mut owner.state().member().unwrap(), &mut joiner, &lease)
            .unwrap();
    assert!(matches!(grant, AccessPoll::Granted(_)));
}
