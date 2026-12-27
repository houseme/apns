//! Asynchronous Apple Push Notification service client for Tokio.
//!
//! Reuse a [Client] across tasks to share its HTTP/2 connection pool and signing cache.
//! The default transport verifies server certificates and only negotiates HTTP/2 over TLS.
//!
//! ```no_run
//! use apns_new::{Client, Environment, Notification, Payload, TokenAuth};
//!
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! let pem = std::fs::read("AuthKey.p8")?;
//! let auth = TokenAuth::new("ABCDEFGHIJ", "0123456789", &pem)?;
//! let client = Client::token(Environment::Sandbox, auth)?;
//! let notification = Notification::new(
//!     std::env::var("APNS_DEVICE_TOKEN")?,
//!     "com.example.app",
//!     Payload::alert("Ready", "Your order is ready.").sound("default"),
//! );
//! let response = client.send(notification).await?;
//! println!("Accepted by APNs: {:?}", response.apns_id);
//! # Ok(()) }
//! ```
//!
//! [Client::send_stream] yields results on completion. [Client::send_batch] collects
//! them in input order. [Client::broadcast] sends Live Activity updates to subscribers.
//! [Client::mock] provides a network-free client.

mod auth;
mod broadcast;
mod client;
mod identity;
mod notification;
mod payload;
mod response;

pub use auth::*;
pub use broadcast::*;
pub use client::{Client, ClientBuilder, Environment, TlsVersion};
pub use identity::Identity;
pub use notification::*;
pub use payload::*;
pub use response::*;
pub use uuid::Uuid;

/// Local configuration, transport, or APNs rejection.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The request cannot be sent as configured.
    #[error("{0}")]
    Invalid(&'static str),
    /// A JSON payload could not be encoded.
    #[error("APNs JSON encoding failed: {0}")]
    Json(#[from] serde_json::Error),
    /// A header or URI could not be constructed.
    #[error("invalid HTTP request: {0}")]
    Http(#[from] http::Error),
    /// A serialized payload exceeds the byte limit.
    #[error("APNs payload is {actual} bytes, limit is {limit}")]
    PayloadTooLarge {
        /// Actual byte length.
        actual: usize,
        /// Maximum allowed byte length.
        limit: usize,
    },
    /// The signing key or JWT could not be used.
    #[error(transparent)]
    Auth(#[from] AuthError),
    /// TLS configuration or client authentication failed.
    #[error("TLS configuration failed: {0}")]
    Tls(#[from] rustls::Error),
    /// The service returned an unexpected response.
    #[error("invalid APNs response: {0}")]
    Protocol(&'static str),
    /// Connection or HTTP/2 failure. Delivery may be uncertain.
    #[error("APNs transport failed: {0}")]
    Transport(#[from] hyper_util::client::legacy::Error),
    /// The request deadline elapsed. Delivery may be uncertain.
    #[error("APNs request timed out")]
    Timeout,
    /// The service refused the request. Inspect the response before retrying.
    #[error(transparent)]
    Rejected(Response),
}
