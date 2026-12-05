//! Byte pumping for peer connections. The handshake, the frame channel and
//! the sweep are sans-IO in `vor-vault`; this module moves their transport
//! messages over a `TransportStream`, taking the engine lock only between
//! network operations.
use crate::vault::ExchangeError;
use std::sync::Arc;
use tokio::sync::Mutex;
use vor_crypto::{connection::JoinAdmission, device::Contact};
use vor_onion::{TransportReceiver, TransportSender, TransportStream, Unadmitted};
use vor_vault::{
    connection::{
        channel::{Inbound, Message, Outbound, Received},
        Connection, PeerFrame, Responded,
    },
    local::{LocalVault, UnlockLease},
    plan::Served,
};

/// The two halves of a connection's transport after its handshake.
pub(crate) struct Wire {
    pub sender: TransportSender,
    pub receiver: TransportReceiver,
}

impl Wire {
    fn new(stream: TransportStream) -> Self {
        let (sender, receiver) = stream.split();
        Self { sender, receiver }
    }
}

/// Write a message a channel sealed, checked as it is released.
pub(crate) async fn transmit(
    transport: &TransportSender,
    message: Message,
) -> Result<(), ExchangeError> {
    transport.send(message.release()?).await?;
    Ok(())
}

/// Seal and write one frame.
pub(crate) async fn send(
    transport: &TransportSender,
    outbound: &mut Outbound,
    frame: &PeerFrame,
) -> Result<(), ExchangeError> {
    transmit(transport, outbound.seal(frame)?).await
}

/// Close the direction with its last frame: the filler that pads it to
/// its bucket, then the frame, each message checked as it is released.
pub(crate) async fn close(
    transport: &TransportSender,
    outbound: Outbound,
    frame: &PeerFrame,
) -> Result<(), ExchangeError> {
    for message in outbound.close(frame)? {
        transmit(transport, message?).await?;
    }
    Ok(())
}

/// The next complete frame, opened from as many cells as it takes. Waiting
/// has no bound here: the caller's stall rule watches the connection's byte
/// progress and ends a dead connection.
pub(crate) async fn receive(
    transport: &mut TransportReceiver,
    inbound: &mut Inbound,
) -> Result<Received, ExchangeError> {
    loop {
        if let Some(received) = inbound.open(&transport.recv().await?)? {
            return Ok(received);
        }
    }
}

/// Connect to a known member. Its contact supplies the Noise key the
/// handshake must prove and the device admission must match. The dial opens
/// this device's next pace window for the member.
pub(crate) async fn dial(
    vault: &Arc<Mutex<LocalVault>>,
    mut stream: TransportStream,
    contact: Contact,
    lease: &UnlockLease,
) -> Result<(Connection, Wire), ExchangeError> {
    let (first, dialing) = {
        let mut guard = vault.lock().await;
        let device = contact.device();
        let first = guard.engine_for(lease)?.initiate(contact)?;
        guard.pull_dialing(lease, device, now())?;
        first
    };
    stream.send(first).await?;
    let reply = stream.recv().await?;
    let connection = dialing.complete(&mut *vault.lock().await.engine_for(lease)?, &reply)?;
    Ok((connection, Wire::new(stream)))
}

/// The moment pace windows are measured from, on the runtime's clock.
pub(crate) fn now() -> std::time::Instant {
    tokio::time::Instant::now().into_std()
}

/// What an incoming connection turned out to be after its handshake.
pub(crate) enum Incoming {
    Member(Connection, Wire),
    Join {
        admission: JoinAdmission,
        outbound: Outbound,
        inbound: Inbound,
        wire: Wire,
    },
}

/// Answer an incoming first message. Anything that fails admission, including
/// a replayed or stale first message, gets no reply at all, so callers learn
/// nothing about this device or vault. A member's reply is released like
/// every later message, so nothing leaves once a membership commit took
/// effect after admission.
pub(crate) async fn answer(
    vault: &Arc<Mutex<LocalVault>>,
    stream: Unadmitted,
    first: &[u8],
    served: Served,
    lease: &UnlockLease,
) -> Result<Incoming, ExchangeError> {
    let responded = vault
        .lock()
        .await
        .engine_for(lease)?
        .respond(first, served, now())?;
    reply(stream.admit(), responded).await
}

async fn reply(stream: TransportStream, responded: Responded) -> Result<Incoming, ExchangeError> {
    let wire = Wire::new(stream);
    Ok(match responded {
        Responded::Member { reply, connection } => {
            transmit(&wire.sender, reply).await?;
            Incoming::Member(connection, wire)
        }
        Responded::Join {
            reply,
            admission,
            outbound,
            inbound,
        } => {
            transmit(&wire.sender, reply).await?;
            Incoming::Join {
                admission,
                outbound,
                inbound,
                wire,
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use vor_crypto::connection::ExchangeOutcome;
    use vor_vault::connection::PeerError;

    /// An owner `a` and a member `b` that know each other's routes, and a
    /// third member the owner can remove.
    struct Vaults {
        _directory: vor_test_fixtures::TemporaryStorageDir,
        a: Arc<Mutex<LocalVault>>,
        b: Arc<Mutex<LocalVault>>,
        third: vor_ids::DeviceKey,
    }

    impl Vaults {
        fn new() -> Self {
            let directory = vor_test_fixtures::vault_directory();
            let clock = vor_test_fixtures::clock();
            let provider = |index: usize| {
                vor_test_fixtures::provider(8211, &format!("generation-{index}"), &clock)
            };
            let mut owner = LocalVault::create(
                &directory.path().join("a.db"),
                vor_test_fixtures::test_master_key_arc(),
                vor_test_fixtures::authority_root(),
                provider(0),
            )
            .unwrap();
            let (third, member) = {
                let mut engine = owner.state().member().unwrap();
                let third = vor_test_fixtures::join_local(
                    &mut engine,
                    vor_core::vault::MemberAccess::ReadWrite,
                    &directory.path().join("c.db"),
                    provider(2),
                );
                let third = third.view().member().unwrap().device_id().unwrap();
                let member = vor_test_fixtures::join_local(
                    &mut engine,
                    vor_core::vault::MemberAccess::ReadWrite,
                    &directory.path().join("b.db"),
                    provider(1),
                );
                (third, member)
            };
            Self {
                _directory: directory,
                a: Arc::new(Mutex::new(owner)),
                b: Arc::new(Mutex::new(member)),
                third,
            }
        }

        /// How `from` dials `to`, and the service `to` answers at.
        async fn route(
            from: &Arc<Mutex<LocalVault>>,
            to: &Arc<Mutex<LocalVault>>,
        ) -> (Contact, Served) {
            let (from, to) = (from.lock().await, to.lock().await);
            let to = to.view().member().unwrap();
            (
                from.view()
                    .member()
                    .unwrap()
                    .access()
                    .unwrap()
                    .dial_candidates(to.device_id().unwrap())
                    .unwrap()[0]
                    .clone(),
                Served::Generation(to.access().unwrap().address_generation().unwrap()),
            )
        }

        /// The owner commits a membership change that keeps `a` and `b`.
        async fn change_membership(&self) {
            let mut a = self.a.lock().await;
            vor_test_fixtures::remove(&mut a.state().member().unwrap(), self.third);
        }
    }

    /// A frame prepared before a membership commit and sent after it never
    /// leaves: a member connection carries nothing across a change of the
    /// membership generation, even one that keeps both ends members.
    #[tokio::test(start_paused = true)]
    async fn no_frame_leaves_a_member_connection_after_a_membership_change() {
        let vaults = Vaults::new();
        let (a, b) = (&vaults.a, &vaults.b);
        let (route, served) = Vaults::route(a, b).await;
        let network = vor_onion::MockNetwork::new();
        let (outgoing, incoming) =
            vor_test_fixtures::pipe(&network, network.dial_port(0).as_ref(), 2).await;
        let a_lease = a.lock().await.lease().unwrap();
        let b_lease = b.lock().await.lease().unwrap();
        let (dialed, answered) = tokio::join!(dial(a, outgoing, route, &a_lease), async {
            let (first, incoming) = incoming
                .first_message(vor_onion::StallRule::default())
                .await
                .unwrap()
                .unwrap();
            answer(b, incoming, &first, served, &b_lease).await
        });
        let (connection, wire) = dialed.unwrap();
        let Ok(Incoming::Member(answered, mut answered_wire)) = answered else {
            panic!("the member was not admitted");
        };
        let frame = PeerFrame::End {
            outcome: ExchangeOutcome::Finished,
            digest: [7; 32],
        };
        let (_, mut outbound, _) = a
            .lock()
            .await
            .engine_for(&a_lease)
            .unwrap()
            .sweep(connection)
            .unwrap();
        vaults.change_membership().await;
        assert!(
            send(&wire.sender, &mut outbound, &frame).await.is_err(),
            "a frame left after the membership changed"
        );
        drop(wire);
        let (_, _, mut inbound) = b
            .lock()
            .await
            .engine_for(&b_lease)
            .unwrap()
            .sweep(answered)
            .unwrap();
        assert!(
            receive(&mut answered_wire.receiver, &mut inbound)
                .await
                .is_err(),
            "the peer received a frame sent after the membership changed"
        );
    }

    /// A membership commit between admitting a member and replying to it
    /// lets no reply hello leave.
    #[tokio::test(start_paused = true)]
    async fn no_reply_hello_leaves_after_a_membership_change() {
        let vaults = Vaults::new();
        let (a, b) = (&vaults.a, &vaults.b);
        let (route, served) = Vaults::route(b, a).await;
        let network = vor_onion::MockNetwork::new();
        let (outgoing, incoming) =
            vor_test_fixtures::pipe(&network, network.dial_port(0).as_ref(), 2).await;
        let a_lease = a.lock().await.lease().unwrap();
        let b_lease = b.lock().await.lease().unwrap();
        let (dialed, replied) = tokio::join!(dial(b, outgoing, route, &b_lease), async {
            let (first, incoming) = vor_test_fixtures::admit_arrival(incoming).await;
            let responded = a
                .lock()
                .await
                .engine_for(&a_lease)
                .unwrap()
                .respond(&first, served, vor_test_fixtures::unpaced_moment())
                .unwrap();
            vaults.change_membership().await;
            reply(incoming, responded).await
        });
        assert!(
            matches!(
                replied,
                Err(ExchangeError::Peer(PeerError::MembershipChanged))
            ),
            "the reply left after the membership changed"
        );
        assert!(dialed.is_err(), "the dialer received a reply");
    }
}
