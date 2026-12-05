#[path = "support/approval.rs"]
mod approval;

use std::{num::NonZeroUsize, sync::Arc, time::Duration};
use tokio::sync::Mutex;
use vor_crypto::pairing::JoinAttempt;
use vor_gossip::{
    listen,
    pairing::{poll_access, AccessError, PollOutcome},
    services::ServiceSet,
    Capacities,
};
use vor_onion::{DialPort, MockNetwork, StallRule, SyncDial};
use vor_vault::local::LocalVault;

#[tokio::test(start_paused = true)]
async fn listener_bounds_connections_and_shuts_down_stalled_tasks() {
    for capacity in [1, 2] {
        let dir = vor_test_fixtures::vault_directory();
        let key = vor_test_fixtures::test_master_key_arc();
        let network = MockNetwork::new();
        let client = network.dial_port(0);
        let caller = vor_crypto::onion::DiscoverySecret::from_seed(&[2; 32]);
        let mut owner = LocalVault::create(
            &dir.path().join("owner.db"),
            key.clone(),
            vor_test_fixtures::authority_root(),
            vor_test_fixtures::provider(1, "listener", &vor_test_fixtures::clock()),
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
        let server = host(&network, &owner);
        let joiner = LocalVault::from_join_attempt(
            &dir.path().join("joiner.db"),
            key,
            JoinAttempt::from_invitation(
                &invite,
                vor_crypto::pairing::DispatchWindow::IMMEDIATE,
                vor_test_fixtures::test_master_key(),
                vor_test_fixtures::provider(2, "listener", &vor_test_fixtures::clock()),
            )
            .unwrap(),
        )
        .unwrap();
        let owner = Arc::new(Mutex::new(owner));
        let joiner = Arc::new(Mutex::new(joiner));
        // A rejected connection must not take down the listener.
        let mut malformed = client
            .sync(invite.committer().address(), &caller)
            .await
            .unwrap();
        malformed
            .send(vor_test_fixtures::wire::first(255))
            .await
            .unwrap();
        // This connection consumes a slot but never sends an opening frame.
        let mut stalled = client
            .sync(invite.committer().address(), &caller)
            .await
            .unwrap();
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let task = tokio::spawn({
            let owner = owner.clone();
            let server = server.clone();
            async move {
                tokio::select! {
                result = listen(
                    owner,
                    server,
                    StallRule::new(Duration::from_secs(5)),
                    Capacities {
                        invitation: NonZeroUsize::new(capacity).unwrap(),
                        ..Capacities::default()
                    },
                ) => result,
                _ = stopped => Ok(()),
                }
            }
        });
        let began = tokio::time::Instant::now();
        let result = poll_access(
            &joiner,
            client.as_ref(),
            StallRule::new(Duration::from_secs(20)),
        )
        .await;
        first_poll(capacity, result, &joiner, client.as_ref(), began).await;
        approval::approve_join(&owner, &joiner).await;
        assert_eq!(
            poll_access(
                &joiner,
                client.as_ref(),
                StallRule::new(Duration::from_secs(20))
            )
            .await
            .unwrap(),
            PollOutcome::Joined
        );
        stop.send(()).unwrap();
        task.await.unwrap().unwrap();
        assert!(malformed.recv().await.is_err());
        assert!(stalled.recv().await.is_err());
        assert_eq!(owner.lock().await.view().member().unwrap().epoch().get(), 1);
    }
}

fn host(network: &Arc<MockNetwork>, owner: &LocalVault) -> Arc<ServiceSet> {
    let server = ServiceSet::new(network.host_port(1), tokio::runtime::Handle::current());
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
    server
}

/// The first poll's outcome behind one stalled caller: with one invitation
/// handler the poll queued behind it for its whole window is dropped
/// unanswered and the next poll is answered at once; with two it is
/// answered at once.
async fn first_poll<D: DialPort + ?Sized>(
    capacity: usize,
    result: Result<PollOutcome, AccessError>,
    joiner: &Arc<Mutex<LocalVault>>,
    client: &D,
    began: tokio::time::Instant,
) {
    if capacity == 1 {
        assert!(
            matches!(result, Err(AccessError::Transport(_))),
            "{result:?}"
        );
        assert_eq!(began.elapsed(), Duration::from_secs(5));
        let again = poll_access(joiner, client, StallRule::new(Duration::from_secs(20)))
            .await
            .unwrap();
        assert_eq!(again, PollOutcome::AwaitingVerification);
        assert_eq!(began.elapsed(), Duration::from_secs(5));
    } else {
        assert_eq!(result.unwrap(), PollOutcome::AwaitingVerification);
        assert!(began.elapsed() < Duration::from_secs(5));
    }
}
