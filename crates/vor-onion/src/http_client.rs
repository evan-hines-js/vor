//! Bounded HTTP requests to onion services over an injected Tor byte stream.
//! The onion address authenticates the service. No resolver, socket dialer,
//! proxy environment lookup, automatic redirect, or automatic retry exists in
//! this layer.
use crate::egress::{ExternalDestination, OutboundStream, TorDestination, TorEgressPort};
use bytes::Bytes;
use http::{header, HeaderValue, Request, Response};
use http_body_util::{BodyExt, Full, Limited};
use hyper_util::rt::TokioIo;
use std::{num::NonZeroU16, sync::Arc, time::Duration};

/// One external onion service port. Construction binds the HTTP Host header
/// to the service; callers cannot override it.
#[derive(Clone, Eq, PartialEq)]
pub struct HttpEndpoint {
    destination: ExternalDestination,
    host: HeaderValue,
}

impl HttpEndpoint {
    /// Parse an onion service address and bind its HTTP endpoint.
    ///
    /// # Errors
    /// Returns `InvalidRequest` if the onion address is invalid.
    pub fn onion_address(address: &str, port: NonZeroU16) -> Result<Self, HttpError> {
        let service: vor_ids::OnionAddress =
            address.parse().map_err(|_| HttpError::InvalidRequest)?;
        Ok(Self::onion(service, port))
    }

    /// Bind a validated onion service and numeric port.
    ///
    /// # Panics
    /// Only if the encoded onion and numeric port cease to be valid HTTP
    /// header text; both types restrict them to valid ASCII characters.
    #[must_use]
    pub fn onion(service: vor_ids::OnionAddress, port: NonZeroU16) -> Self {
        let host = format!("{service}:{port}");
        Self {
            destination: ExternalDestination::onion(service, port),
            host: HeaderValue::from_str(&host).expect("encoded onion and numeric port"),
        }
    }
}

#[derive(Debug, thiserror::Error, Eq, PartialEq)]
pub enum HttpError {
    #[error("invalid API request")]
    InvalidRequest,
    #[error("Tor connection unavailable")]
    Unavailable,
    #[error("HTTP exchange failed")]
    Protocol,
    #[error("API response exceeded its limit or was interrupted")]
    Body,
    #[error("API request timed out")]
    Timeout,
}

pub struct TorHttpClient {
    egress: Arc<dyn TorEgressPort>,
}

impl TorHttpClient {
    #[must_use]
    pub fn new(egress: Arc<dyn TorEgressPort>) -> Self {
        Self { egress }
    }

    /// Exactly one challenge and one follow-up on the same authenticated Tor
    /// stream to an external service, under one deadline, with no body in
    /// either direction larger than `max_body` bytes. No reconnect,
    /// redirect, or automatic retry.
    ///
    /// # Errors
    /// Returns `InvalidRequest` for invalid request routing or body size,
    /// `Unavailable` for a failed Tor connection, `Protocol` for HTTP failures,
    /// `Body` for oversized or interrupted responses, or `Timeout` when the
    /// deadline expires. Propagates errors from `followup`.
    pub async fn execute_challenge<F>(
        &self,
        endpoint: &HttpEndpoint,
        mut request: Request<Bytes>,
        timeout: Duration,
        max_body: usize,
        followup: F,
    ) -> Result<Response<Bytes>, HttpError>
    where
        F: FnOnce(&Response<Bytes>) -> Result<Request<Bytes>, HttpError>,
    {
        prepare_request(endpoint, &mut request, true, max_body)?;
        tokio::time::timeout(timeout, async {
            let stream: OutboundStream = self
                .egress
                .connect(TorDestination::External(endpoint.destination))
                .await
                .map_err(|_| HttpError::Unavailable)?;
            let (mut sender, connection) = hyper::client::conn::http1::Builder::new()
                .max_headers(64)
                .max_buf_size(64 * 1024)
                .handshake(TokioIo::new(stream))
                .await
                .map_err(|_| HttpError::Protocol)?;
            let exchange = async {
                let first = exchange_request(&mut sender, request, max_body).await?;
                let mut request = followup(&first)?;
                prepare_request(endpoint, &mut request, false, max_body)?;
                exchange_request(&mut sender, request, max_body).await
            };
            tokio::pin!(exchange, connection);
            // Drive both halves in this request's lifetime. Cancellation drops
            // the connection; no detached task can continue after timeout.
            tokio::select! {
                biased;
                result = &mut exchange => result,
                _ = &mut connection => {
                    // Hyper reports response/head/body errors through exchange.
                    // A completed response remains valid even if Tor shutdown
                    // fails afterward. Drain the exchange before deciding;
                    // incomplete responses still fail, and the deadline applies.
                    exchange.await
                }
            }
        })
        .await
        .map_err(|_| HttpError::Timeout)?
    }
}

fn prepare_request(
    endpoint: &HttpEndpoint,
    request: &mut Request<Bytes>,
    keep_alive: bool,
    max_body: usize,
) -> Result<(), HttpError> {
    // An API call supplies only an origin-relative resource path. The
    // immutable endpoint controls routing and authority, including on retry.
    if request.uri().scheme().is_some()
        || request.uri().authority().is_some()
        || !request.uri().path().starts_with('/')
        || request.method() == http::Method::CONNECT
        || request.body().len() > max_body
    {
        return Err(HttpError::InvalidRequest);
    }
    request
        .headers_mut()
        .insert(header::HOST, endpoint.host.clone());
    request.headers_mut().insert(
        header::CONNECTION,
        HeaderValue::from_static(if keep_alive { "keep-alive" } else { "close" }),
    );
    // Full<Bytes> has one known body length. Do not let caller-supplied
    // framing headers disagree with it or introduce a second interpretation.
    request.headers_mut().remove(header::TRANSFER_ENCODING);
    let length = HeaderValue::from_str(&request.body().len().to_string())
        .map_err(|_| HttpError::InvalidRequest)?;
    request.headers_mut().insert(header::CONTENT_LENGTH, length);
    Ok(())
}
async fn exchange_request(
    sender: &mut hyper::client::conn::http1::SendRequest<Full<Bytes>>,
    request: Request<Bytes>,
    max_body: usize,
) -> Result<Response<Bytes>, HttpError> {
    let response = sender
        .send_request(request.map(Full::new))
        .await
        .map_err(|_| HttpError::Protocol)?;
    let (parts, body) = response.into_parts();
    let bytes = Limited::new(body, max_body)
        .collect()
        .await
        .map_err(|_| HttpError::Body)?
        .to_bytes();
    Ok(Response::from_parts(parts, bytes))
}
