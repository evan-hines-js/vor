#![cfg(feature = "http-client")]
use bytes::Bytes;
use http::{Request, Response};
use std::{num::NonZeroU16, sync::Arc, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use vor_onion::{
    egress::{ExternalDestination, OutboundStream, TorDestination},
    http_client::{HttpEndpoint, HttpError, TorHttpClient},
};
use vor_test_fixtures::egress::ScriptedEgress;

fn pair() -> (Arc<ScriptedEgress>, DuplexStream) {
    let (client, server) = tokio::io::duplex(4096);
    (
        ScriptedEgress::new([Box::new(client) as OutboundStream]),
        server,
    )
}
/// The largest body these exchanges carry either way.
const LIMIT: usize = 64 * 1024;
fn endpoint() -> HttpEndpoint {
    HttpEndpoint::onion(
        vor_test_fixtures::onion_address(7),
        NonZeroU16::new(80).unwrap(),
    )
}
fn request(path: &str) -> Request<Bytes> {
    Request::builder().uri(path).body(Bytes::new()).unwrap()
}
async fn headers(server: &mut DuplexStream) -> String {
    let mut data = Vec::new();
    while !data.ends_with(b"\r\n\r\n") {
        assert!(data.len() < 4096);
        data.push(server.read_u8().await.unwrap());
    }
    String::from_utf8(data).unwrap()
}
/// The node's answer to an unauthenticated probe.
async fn challenge(server: &mut DuplexStream) {
    headers(server).await;
    server
        .write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n")
        .await
        .unwrap();
}
/// The node's challenge answer: the probe again, now authenticated.
fn authenticated() -> impl Fn(&Response<Bytes>) -> Result<Request<Bytes>, HttpError> {
    |_| Ok(request("/authenticated"))
}

#[tokio::test(start_paused = true)]
async fn redirect_is_returned_without_dialing_its_destination() {
    let (egress, mut server) = pair();
    let client = TorHttpClient::new(egress.clone());
    let endpoint = endpoint();
    let (response, wire) = tokio::join!(
        client.execute_challenge(
            &endpoint,
            request("/terms?version=1"),
            Duration::from_secs(5),
            LIMIT,
            |response| {
                assert_eq!(response.status(), 302);
                Err(HttpError::Protocol)
            }
        ),
        async {
            let wire = headers(&mut server).await;
            server.write_all(b"HTTP/1.1 302 Found\r\nLocation: https://example.invalid/leak\r\nContent-Length: 0\r\n\r\n").await.unwrap();
            wire
        }
    );
    assert_eq!(response.unwrap_err(), HttpError::Protocol);
    assert!(wire.starts_with("GET /terms?version=1 HTTP/1.1\r\n"));
    assert!(wire.contains(".onion:80\r\n"));
    assert_eq!(egress.calls().await.len(), 1);
}

#[tokio::test(start_paused = true)]
async fn failed_tor_dial_never_retries_or_falls_back() {
    let egress = ScriptedEgress::new([]);
    let client = TorHttpClient::new(egress.clone());
    assert_eq!(
        client
            .execute_challenge(
                &endpoint(),
                request("/"),
                Duration::from_secs(1),
                LIMIT,
                authenticated()
            )
            .await
            .unwrap_err(),
        HttpError::Unavailable
    );
    assert_eq!(egress.calls().await.len(), 1);
}

#[tokio::test(start_paused = true)]
async fn absolute_urls_are_rejected_before_any_dial() {
    let (egress, _server) = pair();
    let client = TorHttpClient::new(egress.clone());
    assert_eq!(
        client
            .execute_challenge(
                &endpoint(),
                request("https://example.invalid/"),
                Duration::from_secs(1),
                LIMIT,
                authenticated()
            )
            .await
            .unwrap_err(),
        HttpError::InvalidRequest
    );
    assert_eq!(egress.calls().await.len(), 0);
}

#[tokio::test(start_paused = true)]
async fn timeout_drops_the_connection_during_an_incomplete_response() {
    let (egress, mut server) = pair();
    let client = TorHttpClient::new(egress);
    let endpoint = endpoint();
    let (result, ()) = tokio::join!(
        client.execute_challenge(
            &endpoint,
            request("/"),
            Duration::from_secs(5),
            LIMIT,
            authenticated()
        ),
        async {
            challenge(&mut server).await;
            headers(&mut server).await;
            server
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort")
                .await
                .unwrap();
            let mut byte = [0];
            assert_eq!(
                server.read(&mut byte).await.unwrap(),
                0,
                "timeout must close the stream"
            );
        }
    );
    assert_eq!(result.unwrap_err(), HttpError::Timeout);
}

#[tokio::test(start_paused = true)]
async fn endpoint_and_body_own_authority_and_framing() {
    let (egress, mut server) = pair();
    let client = TorHttpClient::new(egress);
    let endpoint = endpoint();
    let request = Request::builder()
        .method("POST")
        .uri("/rpc")
        .header("Host", "wrong.invalid")
        .header("Content-Length", "999")
        .header("Transfer-Encoding", "chunked")
        .body(Bytes::from_static(b"{}"))
        .unwrap();
    let (response, ()) = tokio::join!(
        client.execute_challenge(
            &endpoint,
            request,
            Duration::from_secs(5),
            LIMIT,
            authenticated()
        ),
        async {
            let wire = headers(&mut server).await.to_ascii_lowercase();
            assert!(wire.contains("content-length: 2\r\n"));
            assert!(!wire.contains("transfer-encoding"));
            assert!(!wire.contains("wrong.invalid"));
            let mut body = [0; 2];
            server.read_exact(&mut body).await.unwrap();
            assert_eq!(body, *b"{}");
            server
                .write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
            headers(&mut server).await;
            server
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nyes")
                .await
                .unwrap();
        }
    );
    assert_eq!(response.unwrap().body(), b"yes".as_slice());
}

#[tokio::test(start_paused = true)]
async fn oversized_response_never_returns_partial_api_data() {
    let (egress, mut server) = pair();
    let client = TorHttpClient::new(egress);
    let endpoint = endpoint();
    let (response, ()) = tokio::join!(
        client.execute_challenge(
            &endpoint,
            request("/"),
            Duration::from_secs(5),
            LIMIT,
            authenticated()
        ),
        async {
            challenge(&mut server).await;
            headers(&mut server).await;
            let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", LIMIT + 1);
            server.write_all(head.as_bytes()).await.unwrap();
            let block = [0; 4096];
            for _ in 0..LIMIT / block.len() {
                server.write_all(&block).await.unwrap();
            }
            server.write_all(&[0]).await.unwrap();
        }
    );
    assert_eq!(response.unwrap_err(), HttpError::Body);
}

/// Model Arti returning `CircuitClosed` from shutdown after delivering a response.
/// The simulator must distinguish response integrity from transport teardown.
struct ShutdownFailure(DuplexStream);
impl tokio::io::AsyncRead for ShutdownFailure {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.0).poll_read(cx, buf)
    }
}
impl tokio::io::AsyncWrite for ShutdownFailure {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.0).poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Err(std::io::Error::new(
            std::io::ErrorKind::ConnectionReset,
            "simulated circuit closed during shutdown",
        )))
    }
}

#[tokio::test(start_paused = true)]
async fn shutdown_failure_preserves_only_complete_responses() {
    for complete in [true, false] {
        let (client, mut server) = tokio::io::duplex(4096);
        let egress = ScriptedEgress::new([Box::new(ShutdownFailure(client)) as OutboundStream]);
        let client = TorHttpClient::new(egress);
        let endpoint = endpoint();
        let (result, ()) = tokio::join!(
            client.execute_challenge(
                &endpoint,
                request("/"),
                Duration::from_secs(2),
                LIMIT,
                authenticated()
            ),
            async {
                challenge(&mut server).await;
                headers(&mut server).await;
                let length = if complete { 3 } else { 5 };
                server.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {length}\r\nConnection: close\r\n\r\nyes").as_bytes()).await.unwrap();
                drop(server);
            }
        );
        if complete {
            assert_eq!(result.unwrap().body(), b"yes".as_slice());
        } else {
            assert!(result.is_err(), "truncated responses must remain errors");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn challenge_followup_stays_on_one_stream_and_revalidates_authority() {
    for foreign in [false, true] {
        let (egress, mut server) = pair();
        let client = TorHttpClient::new(egress.clone());
        let endpoint = endpoint();
        let (result, ()) = tokio::join!(
            client.execute_challenge(
                &endpoint,
                request("/probe"),
                Duration::from_secs(5),
                LIMIT,
                |response| {
                    assert_eq!(response.status(), 401);
                    Ok(request(if foreign {
                        "https://foreign.invalid/leak"
                    } else {
                        "/authenticated"
                    }))
                }
            ),
            async {
                let first = headers(&mut server).await;
                assert!(first.contains("connection: keep-alive\r\n"));
                server
                    .write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n")
                    .await
                    .unwrap();
                if foreign {
                    let mut byte = [0];
                    assert_eq!(server.read(&mut byte).await.unwrap(), 0);
                } else {
                    let second = headers(&mut server).await;
                    assert!(second.starts_with("GET /authenticated HTTP/1.1\r\n"));
                    assert!(second.contains("connection: close\r\n"));
                    server
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                        .await
                        .unwrap();
                }
            }
        );
        if foreign {
            assert_eq!(result.unwrap_err(), HttpError::InvalidRequest);
        } else {
            assert_eq!(result.unwrap().body(), "ok");
        }
        assert_eq!(egress.calls().await.len(), 1);
    }
}

#[tokio::test(start_paused = true)]
async fn challenge_followup_has_one_deadline_and_never_reconnects() {
    let (egress, mut server) = pair();
    let client = TorHttpClient::new(egress.clone());
    let endpoint = endpoint();
    let (result, ()) = tokio::join!(
        client.execute_challenge(
            &endpoint,
            request("/probe"),
            Duration::from_secs(5),
            LIMIT,
            |_| Ok(request("/authenticated"))
        ),
        async {
            headers(&mut server).await;
            tokio::time::sleep(Duration::from_secs(4)).await;
            server
                .write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
            headers(&mut server).await;
            let mut byte = [0];
            assert_eq!(server.read(&mut byte).await.unwrap(), 0);
        }
    );
    assert_eq!(result.unwrap_err(), HttpError::Timeout);
    assert_eq!(egress.calls().await.len(), 1);
}

#[tokio::test]
async fn the_http_client_dials_only_external_destinations() {
    let egress = ScriptedEgress::new([]);
    let client = TorHttpClient::new(egress.clone());
    assert!(client
        .execute_challenge(
            &endpoint(),
            request("/"),
            Duration::from_secs(1),
            LIMIT,
            authenticated()
        )
        .await
        .is_err());
    assert_eq!(
        egress.calls().await,
        vec![TorDestination::External(ExternalDestination::onion(
            vor_test_fixtures::onion_address(7),
            NonZeroU16::new(80).unwrap(),
        ))]
    );
}
