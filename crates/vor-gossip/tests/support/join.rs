//! A hand-driven owner end of one access exchange, through the production
//! responder and record channel.
use vor_crypto::connection::JoinAdmission;
use vor_onion::{Arrival, StallRule, TransportStream};
use vor_vault::{
    connection::{
        channel::{Inbound, Outbound},
        PeerFrame, Responded,
    },
    plan::Served,
    Vault,
};

/// The first message of a joiner's arriving stream.
pub async fn first_message(arrival: Arrival) -> (Vec<u8>, vor_onion::Unadmitted) {
    arrival
        .first_message(StallRule::default())
        .await
        .unwrap()
        .unwrap()
}

/// Answer a joiner's first message as `owner`, admit it and send the reply.
pub async fn answer_join(
    owner: &mut Vault,
    stream: vor_onion::Unadmitted,
    first: &[u8],
    served: Served,
) -> (JoinAdmission, Outbound, Inbound, TransportStream) {
    let Ok(Responded::Join {
        reply,
        admission,
        outbound,
        inbound,
    }) = owner.respond(first, served, vor_test_fixtures::unpaced_moment())
    else {
        panic!("expected an answerable join hello")
    };
    let stream = stream.admit();
    stream.send(reply.release().unwrap()).await.unwrap();
    (admission, outbound, inbound, stream)
}

/// The next frame on `stream`.
pub async fn receive(stream: &mut TransportStream, inbound: &mut Inbound) -> PeerFrame {
    vor_test_fixtures::received(stream, inbound)
        .await
        .unwrap()
        .frame()
        .unwrap()
}
