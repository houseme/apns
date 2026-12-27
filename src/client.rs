use std::{
    fmt,
    num::NonZeroUsize,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use bytes::Bytes;
use futures_util::{Stream, StreamExt, stream};
use http::{Request, StatusCode, Uri, Version, header::AUTHORIZATION, uri::Authority};
use http_body_util::{BodyExt, Full, Limited};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::{
    client::legacy::{Client as HyperClient, connect::HttpConnector},
    rt::{TokioExecutor, TokioTimer},
};
use rustls::{ClientConfig, RootCertStore, client::ResolvesClientCert};
use serde::{Deserialize, Serialize};
use tokio::time::{Instant, timeout_at};

use crate::{Error, ErrorReason, Identity, Notification, Response, TokenAuth};

/// APNs environment. Keep each device token in the environment that issued it.
/// Accepts the aps-environment spelling `development` for the sandbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Environment {
    /// Development builds.
    #[serde(alias = "development")]
    Sandbox,
    /// Distribution builds, including TestFlight.
    Production,
}

impl std::str::FromStr for Environment {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self, Error> {
        match value {
            "development" | "sandbox" => Ok(Self::Sandbox),
            "production" => Ok(Self::Production),
            _ => Err(Error::Invalid(
                "expected sandbox, development or production",
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Service {
    Device,
    Broadcast,
    Channels,
}

impl Environment {
    fn authority(self, service: Service) -> Authority {
        Authority::from_static(match (self, service) {
            (Self::Sandbox, Service::Channels) => {
                "api-manage-broadcast.sandbox.push.apple.com:2195"
            }
            (Self::Production, Service::Channels) => "api-manage-broadcast.push.apple.com:2196",
            (Self::Sandbox, _) => "api.sandbox.push.apple.com",
            (Self::Production, _) => "api.push.apple.com",
        })
    }
}

/// Supported TLS versions for an APNs connection.
#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsVersion {
    /// Negotiate TLS 1.3 or 1.2.
    #[default]
    Auto,
    /// Restrict negotiation to TLS 1.2 for legacy identities.
    Tls12,
    /// Restrict negotiation to TLS 1.3.
    Tls13,
}

enum Credentials {
    Token(TokenAuth),
    Certificate(Identity),
    Resolver(Arc<dyn ResolvesClientCert>),
}

/// Configure a reusable APNs client. Choose one credential before building.
/// The last credential setter replaces any previous selection.
#[must_use]
pub struct ClientBuilder {
    environment: Environment,
    endpoint: Option<String>,
    credentials: Option<Credentials>,
    timeout: Duration,
    idle: Option<Duration>,
    keep_alive: Option<Duration>,
    keep_alive_while_idle: bool,
    tls: TlsVersion,
    roots: Vec<Vec<u8>>,
}

impl fmt::Debug for ClientBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientBuilder")
            .field("environment", &self.environment)
            .field("timeout", &self.timeout)
            .field("tls", &self.tls)
            .finish_non_exhaustive()
    }
}

impl ClientBuilder {
    /// Authenticate with a shared provider signing key.
    pub fn token(mut self, auth: TokenAuth) -> Self {
        self.credentials = Some(Credentials::Token(auth));
        self
    }

    /// Authenticate with a client certificate.
    pub fn certificate(mut self, identity: Identity) -> Self {
        self.credentials = Some(Credentials::Certificate(identity));
        self
    }

    /// Select a client certificate during each TLS handshake, e.g. for an external signer.
    pub fn certificate_resolver(mut self, resolver: Arc<dyn ResolvesClientCert>) -> Self {
        self.credentials = Some(Credentials::Resolver(resolver));
        self
    }

    /// Override the HTTPS origin for **all** operations, including channel management.
    /// Supply only a trusted origin. It receives credentials and notification data.
    pub fn endpoint(mut self, origin: impl Into<String>) -> Self {
        self.endpoint = Some(origin.into());
        self
    }

    /// Extend the built-in WebPKI trust anchors with a DER-encoded root certificate.
    pub fn add_root_certificate(mut self, cert: Vec<u8>) -> Self {
        self.roots.push(cert);
        self
    }

    /// Deadline per submission, including connection, response body and any
    /// provider token refresh. Defaults to 20 seconds. Delayed retries each
    /// get a fresh deadline. Use Tokio's timeout around send for a total limit.
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Set how long to retain idle connections. Defaults to no idle cutoff.
    pub fn pool_idle_timeout(mut self, idle: Option<Duration>) -> Self {
        self.idle = idle;
        self
    }

    /// Configure HTTP/2 PINGs, including while idle. Defaults to one hour.
    /// Pass `None` to disable PINGs.
    pub fn keep_alive_interval(mut self, interval: Option<Duration>) -> Self {
        self.keep_alive = interval;
        self
    }

    /// Send configured PINGs on idle connections too (the default). Disable
    /// this to probe only connections with requests in flight.
    pub fn keep_alive_while_idle(mut self, enabled: bool) -> Self {
        self.keep_alive_while_idle = enabled;
        self
    }

    /// Restrict TLS negotiation. Defaults to [TlsVersion::Auto].
    pub fn tls_version(mut self, tls: TlsVersion) -> Self {
        self.tls = tls;
        self
    }

    /// Validate credentials and configuration without opening a connection.
    pub fn build(self) -> Result<Client, Error> {
        let credentials = self
            .credentials
            .ok_or(Error::Invalid("missing APNs credentials"))?;
        if self.timeout.is_zero()
            || self.keep_alive.is_some_and(|d| d.is_zero())
            || self.idle.is_some_and(|d| d.is_zero())
        {
            return Err(Error::Invalid(
                "timeouts and keep-alive intervals must be positive",
            ));
        }
        let endpoint = self.endpoint.as_deref().map(parse_endpoint).transpose()?;
        let mut roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        for root in self.roots {
            roots.add(root.into())?;
        }
        let versions: &[_] = match self.tls {
            TlsVersion::Auto => rustls::DEFAULT_VERSIONS,
            TlsVersion::Tls12 => &[&rustls::version::TLS12],
            TlsVersion::Tls13 => &[&rustls::version::TLS13],
        };
        #[expect(
            deprecated,
            reason = "Select ring explicitly without relying on a process-global TLS provider"
        )]
        let config =
            ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_protocol_versions(versions)?
                .with_root_certificates(roots);
        let (tls, signer) = match credentials {
            Credentials::Token(auth) => (config.with_no_client_auth(), Some(auth)),
            Credentials::Certificate(identity) => (
                config.with_client_auth_cert(identity.chain, identity.key)?,
                None,
            ),
            Credentials::Resolver(resolver) => (config.with_client_cert_resolver(resolver), None),
        };
        let connector = HttpsConnectorBuilder::new()
            .with_tls_config(tls)
            .https_only()
            .enable_http2()
            .build();
        let transport = HyperClient::builder(TokioExecutor::new())
            .http2_only(true)
            .timer(TokioTimer::new())
            .pool_timer(TokioTimer::new())
            .pool_idle_timeout(self.idle)
            .http2_keep_alive_interval(self.keep_alive)
            .http2_keep_alive_while_idle(self.keep_alive_while_idle)
            .retry_canceled_requests(false)
            .build(connector);
        Ok(Client(Arc::new(Inner {
            environment: self.environment,
            endpoint,
            timeout: self.timeout,
            signer,
            transport: Transport::Https(transport),
        })))
    }
}

fn parse_endpoint(origin: &str) -> Result<Authority, Error> {
    let invalid =
        || Error::Invalid("expected an HTTPS origin without credentials, path, query or fragment");
    let uri: Uri = origin.parse().map_err(|_| invalid())?;
    let authority = uri.authority().ok_or_else(invalid)?;
    if uri.scheme_str() != Some("https")
        || uri.path() != "/"
        || uri.query().is_some()
        || origin.contains('#')
        || authority.as_str().contains('@')
        || authority.host().is_empty()
        || (authority.as_str() != authority.host() && authority.port_u16().is_none_or(|p| p == 0))
    {
        return Err(invalid());
    }
    Ok(authority.clone())
}

type Mock = dyn Fn(&Request<Bytes>) -> http::Response<Bytes> + Send + Sync;
#[expect(
    clippy::large_enum_variant,
    reason = "Already behind Arc<Inner>, avoid another allocation for every real client"
)]
enum Transport {
    Https(HyperClient<HttpsConnector<HttpConnector>, Full<Bytes>>),
    Mock(Box<Mock>),
}

struct Inner {
    environment: Environment,
    endpoint: Option<Authority>,
    timeout: Duration,
    signer: Option<TokenAuth>,
    transport: Transport,
}

/// A cheaply cloneable handle to a shared HTTP/2 pool and authentication state.
#[derive(Clone)]
pub struct Client(Arc<Inner>);

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("environment", &self.0.environment)
            .finish_non_exhaustive()
    }
}

impl Client {
    /// Configure transport, credentials and timeouts.
    pub fn builder(environment: Environment) -> ClientBuilder {
        ClientBuilder {
            environment,
            endpoint: None,
            credentials: None,
            timeout: Duration::from_secs(20),
            idle: None,
            keep_alive: Some(Duration::from_secs(3600)),
            keep_alive_while_idle: true,
            tls: TlsVersion::Auto,
            roots: Vec::new(),
        }
    }

    /// Connect using a provider key and the default transport settings.
    pub fn token(environment: Environment, auth: TokenAuth) -> Result<Self, Error> {
        Self::builder(environment).token(auth).build()
    }

    /// Connect using mutual TLS and the default transport settings.
    pub fn certificate(environment: Environment, identity: Identity) -> Result<Self, Error> {
        Self::builder(environment).certificate(identity).build()
    }

    /// Run the real validation, routing and response handling against a synchronous
    /// in-memory responder. No credentials or network access are used.
    pub fn mock(
        environment: Environment,
        respond: impl Fn(&Request<Bytes>) -> http::Response<Bytes> + Send + Sync + 'static,
    ) -> Self {
        Self(Arc::new(Inner {
            environment,
            endpoint: None,
            signer: None,
            timeout: Duration::from_secs(20),
            transport: Transport::Mock(Box::new(respond)),
        }))
    }

    /// Submit one notification. Success means APNs accepted the request.
    /// An expired provider token is refreshed once per submission. Delayed
    /// retries require an explicit [Notification::retry_limit].
    pub async fn send(&self, notification: Notification) -> Result<Response, Error> {
        let expiration = notification.expiration;
        let limit = if expiration == Some(0) {
            0
        } else {
            usize::from(notification.retry_limit).min(crate::response::RETRY_SECONDS.len())
        };
        let mut request = notification.into_request()?;
        if self.0.signer.is_some() && !request.headers().contains_key("apns-topic") {
            return Err(Error::Invalid(
                "token authentication requires an explicit topic",
            ));
        }
        if request.headers()["apns-push-type"] == "location"
            && self.0.signer.is_none()
            && matches!(self.0.transport, Transport::Https(_))
        {
            return Err(Error::Invalid(
                "location pushes require token authentication",
            ));
        }
        let mut retries = 0;
        let response = loop {
            // The common one-shot path moves the request without a retry copy.
            let next = (retries < limit).then(|| request.clone());
            let rejection = match self.execute(Service::Device, request, StatusCode::OK).await {
                Ok(response) => break response,
                Err(Error::Rejected(rejection)) => rejection,
                Err(error) => return Err(error),
            };
            let Some(next) = next else {
                return Err(Error::Rejected(rejection));
            };
            let Some(delay) = rejection.retry_delay(retries, expiration) else {
                return Err(Error::Rejected(rejection));
            };
            tokio::time::sleep(delay).await;
            // A suspended worker may awaken well after its scheduled delay.
            if let Some(expiry) = expiration
                && !SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .is_ok_and(|now| now.as_secs() < expiry)
            {
                return Err(Error::Rejected(rejection));
            }
            request = next;
            retries += 1;
        };
        Ok(Response::from_parts(
            response.status(),
            response.headers(),
            response.body(),
        ))
    }

    /// Send lazily with bounded concurrency. Each result carries its zero-based
    /// input index and is yielded as soon as it finishes. The stream does no
    /// work unless polled. Dropping it cancels pending work, though APNs may
    /// already have accepted a submitted request.
    pub fn send_stream(
        &self,
        notifications: impl IntoIterator<Item = Notification>,
        concurrency: NonZeroUsize,
    ) -> impl Stream<Item = (usize, Result<Response, Error>)> + Unpin {
        stream::iter(notifications)
            .enumerate()
            .map(move |(index, notification)| async move { (index, self.send(notification).await) })
            .buffer_unordered(concurrency.get())
    }

    /// Collect [Self::send_stream] in input order, including local failures.
    pub async fn send_batch(
        &self,
        notifications: impl IntoIterator<Item = Notification>,
        concurrency: NonZeroUsize,
    ) -> Vec<Result<Response, Error>> {
        let mut pending = self.send_stream(notifications, concurrency);
        let mut outcomes = Vec::new();
        while let Some((index, outcome)) = pending.next().await {
            if index >= outcomes.len() {
                outcomes.resize_with(index + 1, || None);
            }
            outcomes[index] = Some(outcome);
        }
        outcomes.into_iter().flatten().collect()
    }

    pub(crate) async fn execute(
        &self,
        service: Service,
        mut request: Request<Bytes>,
        expected: StatusCode,
    ) -> Result<http::Response<Bytes>, Error> {
        let authority = self
            .0
            .endpoint
            .clone()
            .unwrap_or_else(|| self.0.environment.authority(service));
        *request.uri_mut() = Uri::builder()
            .scheme("https")
            .authority(authority)
            .path_and_query(request.uri().path())
            .build()?;
        *request.version_mut() = Version::HTTP_2;
        let deadline = Instant::now()
            .checked_add(self.0.timeout)
            .ok_or(Error::Invalid("request timeout is too large"))?;
        let Some(signer) = &self.0.signer else {
            return self.exchange(request, service, expected, deadline).await;
        };

        let authorization = signer.bearer()?;
        request
            .headers_mut()
            .insert(AUTHORIZATION, authorization.clone());
        let result = self
            .exchange(request.clone(), service, expected, deadline)
            .await;
        if matches!(&result, Err(Error::Rejected(r)) if r.status == StatusCode::FORBIDDEN
            && r.reason == Some(ErrorReason::ExpiredProviderToken))
        {
            signer.invalidate_if_matches(&authorization);
            request
                .headers_mut()
                .insert(AUTHORIZATION, signer.bearer()?);
            return self.exchange(request, service, expected, deadline).await;
        }
        result
    }

    async fn exchange(
        &self,
        request: Request<Bytes>,
        service: Service,
        expected: StatusCode,
        deadline: Instant,
    ) -> Result<http::Response<Bytes>, Error> {
        let response = match &self.0.transport {
            Transport::Mock(respond) => respond(&request),
            Transport::Https(transport) => {
                if Instant::now() >= deadline {
                    return Err(Error::Timeout);
                }
                let response = timeout_at(deadline, transport.request(request.map(Full::new)))
                    .await
                    .map_err(|_| Error::Timeout)??;
                let (parts, body) = response.into_parts();
                // Channel listings can contain up to 10,000 IDs. Rejections are small.
                let limit = if service == Service::Channels && parts.status == expected {
                    4 * 1024 * 1024
                } else {
                    64 * 1024
                };
                let body = match timeout_at(deadline, Limited::new(body, limit).collect()).await {
                    Ok(Ok(collected)) => collected.to_bytes(),
                    // Keep the rejection and its headers but never act on a partial reason.
                    _ if parts.status != expected => Bytes::new(),
                    Err(_) => return Err(Error::Timeout),
                    Ok(Err(_)) => {
                        return Err(Error::Protocol("incomplete or oversized response body"));
                    }
                };
                http::Response::from_parts(parts, body)
            }
        };
        if response.status() != expected {
            return Err(Error::Rejected(Response::from_parts(
                response.status(),
                response.headers(),
                response.body(),
            )));
        }
        Ok(response)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn environment_accepts_entitlements_and_serializes_canonically() {
        for (input, environment, canonical) in [
            ("development", Environment::Sandbox, "sandbox"),
            ("sandbox", Environment::Sandbox, "sandbox"),
            ("production", Environment::Production, "production"),
        ] {
            assert_eq!(input.parse::<Environment>().unwrap(), environment);
            assert_eq!(
                serde_json::from_value::<Environment>(input.into()).unwrap(),
                environment
            );
            assert_eq!(serde_json::to_value(environment).unwrap(), canonical);
        }
        for invalid in ["", "dev", "prod", "testflight"] {
            assert!(invalid.parse::<Environment>().is_err());
            assert!(serde_json::from_value::<Environment>(invalid.into()).is_err());
        }
    }

    #[test]
    fn accepts_only_https_origins() {
        for host in ["localhost", "localhost:2197", "127.0.0.1:443", "[::1]:1234"] {
            assert_eq!(parse_endpoint(&format!("https://{host}/")).unwrap(), host);
        }
        for endpoint in [
            "",
            "localhost",
            "http://localhost",
            "https://host:0",
            "https://host:bogus",
            "https://host:65536",
            "https://host/path",
            "https://user@host",
            "https://host?x",
            "https://host#fragment",
        ] {
            assert!(parse_endpoint(endpoint).is_err(), "{endpoint}");
        }
        assert!(Client::builder(Environment::Sandbox).build().is_err());
    }
}
