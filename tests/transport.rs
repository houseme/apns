//! Exercise the public client through TLS and real HTTP/2 frames on loopback.
//! All keys and certificates are generated in memory for each test.

use std::{
    convert::Infallible,
    future::{pending, ready},
    net::Ipv4Addr,
    num::NonZeroUsize,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use apns_new::{
    Broadcast, Client, Environment, Error, ErrorReason, Identity, LiveActivity, Notification,
    Payload, Priority, StoragePolicy, TokenAuth,
};
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use bytes::Bytes;
use http::{Method, Request, Response, StatusCode, Version};
use http_body_util::{BodyExt, Full};
use hyper::{body::Incoming, server::conn::http2, service::service_fn};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::{
    RootCertStore, ServerConfig,
    pki_types::{CertificateDer, PrivatePkcs8KeyDer},
    server::WebPkiClientVerifier,
};
use serde_json::{Value, json};
use tokio::{
    net::TcpListener,
    sync::{Notify, mpsc},
    time::timeout,
};
use tokio_rustls::TlsAcceptor;

const DEVICE: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const TOPIC: &str = "org.example.app";
const ID: &str = "301edebe-40d3-4cc0-83d3-22c0208d3f48";

struct Gateway {
    endpoint: String,
    root: Vec<u8>,
    requests: mpsc::UnboundedReceiver<Request<Bytes>>,
}

impl Gateway {
    fn token_client(&self, key: &rcgen::KeyPair, timeout: Duration) -> Client {
        self.token_builder(key).timeout(timeout).build().unwrap()
    }

    fn token_builder(&self, key: &rcgen::KeyPair) -> apns_new::ClientBuilder {
        let auth = TokenAuth::from_der("ABCDEFGHIJ", "0123456789", &key.serialize_der()).unwrap();
        Client::builder(Environment::Sandbox)
            .endpoint(self.endpoint.clone())
            .add_root_certificate(self.root.clone())
            .token(auth)
    }

    async fn start<F, B>(
        client_cert: Option<CertificateDer<'static>>,
        reply: impl Fn(&Request<Bytes>) -> F + Send + Sync + 'static,
    ) -> Self
    where
        F: Future<Output = Response<B>> + Send + 'static,
        B: hyper::body::Body<Data = Bytes, Error = Infallible> + Send + 'static,
    {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap();
        let config = match client_cert {
            Some(cert) => {
                let mut roots = RootCertStore::empty();
                roots.add(cert).unwrap();
                let verifier =
                    WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
                        .build()
                        .unwrap();
                config.with_client_cert_verifier(verifier)
            }
            None => config.with_no_client_auth(),
        };
        let server = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
        let root = server.cert.der().to_vec();
        let key = PrivatePkcs8KeyDer::from(server.signing_key.serialize_der());
        let mut config = config
            .with_single_cert(vec![server.cert.der().clone()], key.into())
            .unwrap();
        config.alpn_protocols = vec![b"h2".to_vec()];

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let endpoint = format!("https://{}", listener.local_addr().unwrap());
        let (tx, requests) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            // The second push can only succeed by reusing the HTTP/2 connection.
            drop(listener);
            let tls = TlsAcceptor::from(Arc::new(config))
                .accept(socket)
                .await
                .unwrap();
            assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
            let version = tls.get_ref().1.protocol_version().unwrap();
            let reply = Arc::new(reply);
            let service = service_fn(move |request: Request<Incoming>| {
                let (tx, reply) = (tx.clone(), reply.clone());
                async move {
                    let (mut parts, body) = request.into_parts();
                    parts.extensions.insert(version);
                    let request =
                        Request::from_parts(parts, body.collect().await.unwrap().to_bytes());
                    let response = reply(&request);
                    tx.send(request).unwrap();
                    Ok::<_, Infallible>(response.await)
                }
            });
            // Timed-out clients may reset a stream or close the socket.
            let _ = http2::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(tls), service)
                .await;
        });
        Self {
            endpoint,
            root,
            requests,
        }
    }
}

fn accepted() -> Response<Full<Bytes>> {
    Response::builder()
        .header("apns-id", ID)
        .body(Full::default())
        .unwrap()
}

#[tokio::test]
async fn sends_signed_alert_and_background_over_one_connection() {
    let mut gateway = Gateway::start(None, |_| ready(accepted())).await;
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let client = gateway.token_client(&key, Duration::from_secs(5));

    let omitted = Notification::for_certificate(DEVICE, Payload::body("no topic"));
    assert!(matches!(client.send(omitted).await, Err(Error::Invalid(_))));
    assert!(gateway.requests.is_empty());
    let response = client
        .send(Notification::new(
            DEVICE,
            TOPIC,
            Payload::alert("Updates", "已送达"),
        ))
        .await
        .unwrap();
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(response.apns_id.as_deref(), Some(ID));
    let alert = gateway.requests.try_recv().unwrap();
    assert_eq!(alert.version(), Version::HTTP_2);
    assert_eq!(alert.method(), Method::POST);
    assert_eq!(alert.uri().path(), format!("/3/device/{DEVICE}"));
    assert_eq!(alert.headers()["apns-topic"], TOPIC);
    assert_eq!(alert.headers()["apns-push-type"], "alert");
    assert_eq!(alert.headers()["content-type"], "application/json");
    assert_eq!(
        serde_json::from_slice::<Value>(alert.body()).unwrap(),
        json!({"aps":{"alert":{"title":"Updates","body":"已送达"}}})
    );

    let authorization = alert.headers()["authorization"].to_str().unwrap();
    let jwt = authorization.strip_prefix("bearer ").unwrap();
    let (signed, signature) = jwt.rsplit_once('.').unwrap();
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, key.public_key_raw())
        .verify(
            signed.as_bytes(),
            &URL_SAFE_NO_PAD.decode(signature).unwrap(),
        )
        .unwrap();

    client
        .clone()
        .send(Notification::new(DEVICE, TOPIC, Payload::background()))
        .await
        .unwrap();
    let background = gateway.requests.try_recv().unwrap();
    assert_eq!(background.headers()["authorization"], authorization);
    assert_eq!(background.headers()["apns-push-type"], "background");
    assert_eq!(background.headers()["apns-priority"], "5");
    assert_eq!(
        serde_json::from_slice::<Value>(background.body()).unwrap(),
        json!({"aps":{"content-available":1}})
    );
}

#[tokio::test]
async fn authenticates_with_client_certificate_and_preserves_rejection() {
    let provider = rcgen::generate_simple_self_signed(vec!["provider.example".into()]).unwrap();
    let identity = Identity::from_pem(
        provider.cert.pem().as_bytes(),
        provider.signing_key.serialize_pem().as_bytes(),
    )
    .unwrap();
    let mut gateway = Gateway::start(Some(provider.cert.der().clone()), |_| {
        ready(
            Response::builder()
                .status(StatusCode::GONE)
                .header("apns-id", ID)
                .body(Full::new(Bytes::from_static(
                    br#"{"reason":"Unregistered","timestamp":1725000123456}"#,
                )))
                .unwrap(),
        )
    })
    .await;
    let client = Client::builder(Environment::Sandbox)
        .endpoint(gateway.endpoint)
        .add_root_certificate(gateway.root)
        .timeout(Duration::from_secs(5))
        .tls_version(apns_new::TlsVersion::Tls12)
        .certificate(identity)
        .build()
        .unwrap();

    let result = client
        .send(Notification::new(DEVICE, TOPIC, Payload::background()))
        .await;
    let Err(Error::Rejected(response)) = result else {
        panic!("expected a structured APNs rejection, got {result:?}");
    };
    assert_eq!(response.status, StatusCode::GONE);
    assert_eq!(response.apns_id.as_deref(), Some(ID));
    assert_eq!(response.timestamp, Some(1_725_000_123_456));
    assert!(response.should_disable(1_725_000_123_455));
    assert!(!response.should_disable(1_725_000_123_457));
    let request = gateway.requests.try_recv().unwrap();
    assert_eq!(
        request.extensions().get::<rustls::ProtocolVersion>(),
        Some(&rustls::ProtocolVersion::TLSv1_2)
    );
    assert!(!request.headers().contains_key("authorization"));
}

#[tokio::test]
async fn deadline_bounds_a_stalled_stream_and_leaves_the_connection_usable() {
    let mut gateway = Gateway::start(None, |request| {
        let stall = request.headers()["apns-push-type"] == "background";
        async move {
            if stall {
                pending::<()>().await;
            }
            accepted()
        }
    })
    .await;
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let client = gateway.token_client(&key, Duration::from_secs(1));

    let send = client.send(Notification::new(DEVICE, TOPIC, Payload::background()).retry_limit(2));
    let result = timeout(Duration::from_secs(5), send)
        .await
        .expect("client failed to apply the configured request deadline");
    assert!(matches!(result, Err(Error::Timeout)));
    gateway
        .requests
        .try_recv()
        .expect("the stalled stream reached the server");
    client
        .send(Notification::new(
            DEVICE,
            TOPIC,
            Payload::alert("Next", "OK"),
        ))
        .await
        .unwrap();
    let next = gateway.requests.try_recv().unwrap();
    assert_eq!(next.headers()["apns-push-type"], "alert");
}

#[tokio::test]
async fn refreshes_expired_credentials_only_once_and_returns_rate_limits_to_caller() {
    let index = AtomicUsize::new(0);
    let mut gateway = Gateway::start(None, move |_| {
        ready(match index.fetch_add(1, Ordering::Relaxed) {
            0 | 3 | 4 => Response::builder()
                .status(StatusCode::FORBIDDEN)
                .body(Full::new(Bytes::from_static(
                    br#"{"reason":"ExpiredProviderToken"}"#,
                )))
                .unwrap(),
            2 => Response::builder()
                .status(StatusCode::TOO_MANY_REQUESTS)
                .header("retry-after", "45")
                .body(Full::new(Bytes::from_static(
                    br#"{"reason":"TooManyRequests"}"#,
                )))
                .unwrap(),
            _ => accepted(),
        })
    })
    .await;
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let client = gateway.token_client(&key, Duration::from_secs(5));
    let push = || Notification::new(DEVICE, TOPIC, Payload::background());

    client.send(push()).await.unwrap();
    let initial = gateway.requests.try_recv().unwrap();
    let refreshed = gateway.requests.try_recv().unwrap();
    assert_ne!(
        initial.headers()["authorization"],
        refreshed.headers()["authorization"]
    );
    assert_eq!(initial.uri(), refreshed.uri());
    assert_eq!(initial.body(), refreshed.body());

    let Err(Error::Rejected(busy)) = client.send(push()).await else {
        panic!("expected throttling to reach the caller without a retry");
    };
    assert_eq!(busy.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(busy.retry_after, Some(Duration::from_secs(45)));
    let throttled = gateway.requests.try_recv().unwrap();
    assert_eq!(
        refreshed.headers()["authorization"],
        throttled.headers()["authorization"]
    );
    assert!(gateway.requests.is_empty());

    let Err(Error::Rejected(expired)) = client.send(push()).await else {
        panic!("expected a second expiration to stop provider-token retries");
    };
    assert_eq!(expired.reason, Some(ErrorReason::ExpiredProviderToken));
    assert_eq!(gateway.requests.len(), 2);
}

#[tokio::test]
async fn manages_a_channel_and_broadcasts_a_live_activity_update() {
    const CHANNEL: &str = "dGVzdA==";
    const CONFIG: &str = r#"{"message-storage-policy":1,"push-type":"LiveActivity"}"#;
    let mut gateway = Gateway::start(None, |request| {
        let response = Response::builder();
        let (response, body) = match (request.method(), request.uri().path()) {
            (&Method::POST, "/1/apps/org.example.app/channels") => (
                response
                    .status(StatusCode::CREATED)
                    .header("apns-channel-id", CHANNEL),
                "",
            ),
            (&Method::GET, "/1/apps/org.example.app/channels") => (response, CONFIG),
            (&Method::GET, "/1/apps/org.example.app/all-channels") => {
                (response, r#"{"channels":["dGVzdA=="]}"#)
            }
            (&Method::POST, "/4/broadcasts/apps/org.example.app") => (
                response
                    .header("apns-request-id", ID)
                    .header("apns-unique-id", "sandbox-id"),
                "",
            ),
            (&Method::DELETE, "/1/apps/org.example.app/channels") => {
                (response.status(StatusCode::NO_CONTENT), "")
            }
            _ => (response.status(StatusCode::NOT_FOUND), ""),
        };
        ready(
            response
                .body(Full::new(Bytes::from_static(body.as_bytes())))
                .unwrap(),
        )
    })
    .await;
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let client = gateway.token_client(&key, Duration::from_secs(5));
    let id = client
        .create_channel(TOPIC, StoragePolicy::MostRecent)
        .await
        .unwrap();
    assert_eq!(id, CHANNEL);
    let create = gateway.requests.try_recv().unwrap();
    assert!(create.headers().contains_key("authorization"));
    assert_eq!(
        serde_json::from_slice::<Value>(create.body()).unwrap(),
        serde_json::from_str::<Value>(CONFIG).unwrap()
    );

    assert_eq!(
        client.read_channel(TOPIC, &id).await.unwrap(),
        StoragePolicy::MostRecent
    );
    let read = gateway.requests.try_recv().unwrap();
    assert_eq!(read.headers()["apns-channel-id"], CHANNEL);
    assert_eq!(client.list_channels(TOPIC).await.unwrap(), [CHANNEL]);
    let list = gateway.requests.try_recv().unwrap();
    assert!(!list.headers().contains_key("apns-channel-id"));

    let payload = LiveActivity::update(1_725_000_123, json!({"score":2}))
        .unwrap()
        .into_payload();
    let message = Broadcast::new(TOPIC, &id, payload)
        .priority(Priority::High)
        .expiration(0)
        .request_id(uuid::Uuid::parse_str(ID).unwrap());
    let response = client.broadcast(message).await.unwrap();
    assert_eq!(response.apns_id.as_deref(), Some(ID));
    assert_eq!(response.apns_unique_id.as_deref(), Some("sandbox-id"));
    let published = gateway.requests.try_recv().unwrap();
    assert_eq!(published.headers()["apns-channel-id"], CHANNEL);
    assert_eq!(published.headers()["apns-request-id"], ID);
    assert_eq!(published.headers()["apns-priority"], "10");
    assert_eq!(published.headers()["apns-expiration"], "0");
    assert_eq!(published.headers()["apns-push-type"], "liveactivity");
    let body = serde_json::from_slice::<Value>(published.body()).unwrap();
    assert_eq!(body["aps"]["event"], "update");
    assert_eq!(body["aps"]["content-state"]["score"], 2);

    client.delete_channel(TOPIC, &id).await.unwrap();
    let delete = gateway.requests.try_recv().unwrap();
    assert_eq!(delete.headers()["apns-channel-id"], CHANNEL);
}

#[tokio::test]
async fn batch_limits_active_streams_and_restores_input_order() {
    let gates = Arc::new([Notify::new(), Notify::new(), Notify::new()]);
    let releases = gates.clone();
    let mut gateway = Gateway::start(None, move |request| {
        let id = request.headers().get("apns-id").cloned();
        let gates = gates.clone();
        async move {
            let Some(id) = id else {
                return accepted();
            };
            let index = uuid::Uuid::parse_str(id.to_str().unwrap())
                .unwrap()
                .as_u128();
            gates[usize::try_from(index).unwrap()].notified().await;
            Response::builder()
                .header("apns-id", id)
                .body(Full::default())
                .unwrap()
        }
    })
    .await;
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let client = gateway.token_client(&key, Duration::from_secs(5));
    let push = || Notification::new(DEVICE, TOPIC, Payload::background());
    // Negotiate a connection before testing stream concurrency.
    client.send(push()).await.unwrap();
    gateway.requests.try_recv().unwrap();

    let ids = [0, 1, 2].map(uuid::Uuid::from_u128);
    let batch = client.send_batch(ids.map(|id| push().id(id)), NonZeroUsize::new(2).unwrap());
    let schedule = async {
        let first = gateway.requests.recv().await.unwrap();
        let second = gateway.requests.recv().await.unwrap();
        let mut active = [
            first.headers()["apns-id"].to_str().unwrap(),
            second.headers()["apns-id"].to_str().unwrap(),
        ];
        active.sort_unstable();
        assert_eq!(active, [ids[0].to_string(), ids[1].to_string()]);
        assert!(
            timeout(Duration::from_millis(100), gateway.requests.recv())
                .await
                .is_err()
        );
        releases[1].notify_one();
        let third = gateway.requests.recv().await.unwrap();
        assert_eq!(third.headers()["apns-id"], ids[2].to_string());
        releases[2].notify_one();
        releases[0].notify_one();
    };
    let (results, ()) = timeout(Duration::from_secs(4), async {
        tokio::join!(batch, schedule)
    })
    .await
    .expect("two requests must run concurrently and the next must start when one finishes");
    assert_eq!(results.len(), ids.len());
    for (result, id) in results.into_iter().zip(ids) {
        assert_eq!(result.unwrap().apns_id.unwrap(), id.to_string());
    }
}

#[tokio::test]
async fn oversized_rejection_body_retains_retry_metadata() {
    let gateway = Gateway::start(None, |_| {
        ready(
            Response::builder()
                .status(429)
                .header("retry-after", "60")
                .header("apns-id", ID)
                .body(Full::new(Bytes::from(vec![b' '; 65537])))
                .unwrap(),
        )
    })
    .await;
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let client = gateway.token_client(&key, Duration::from_secs(5));
    let result = client
        .send(Notification::new(DEVICE, TOPIC, Payload::background()))
        .await;
    let Err(Error::Rejected(response)) = result else {
        panic!("expected a rate limit")
    };
    assert_eq!(response.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(response.apns_id.as_deref(), Some(ID));
    assert_eq!(response.retry_after, Some(Duration::from_secs(60)));
    assert!(response.is_retryable());
}

#[tokio::test]
async fn stalled_error_body_preserves_rejection_but_never_infers_a_reason() {
    use futures_util::{StreamExt, stream};
    use http_body_util::StreamBody;
    use hyper::body::Frame;

    let gateway = Gateway::start(None, |request| {
        let status = if request.headers()["apns-push-type"] == "background" {
            429
        } else {
            200
        };
        // Even a complete-looking JSON object must not be trusted before END_STREAM.
        let body = stream::iter([Ok::<_, Infallible>(Frame::data(Bytes::from_static(
            br#"{"reason":"Unregistered","timestamp":123}"#,
        )))])
        .chain(stream::pending());
        ready(
            Response::builder()
                .status(status)
                .header("retry-after", "91")
                .header("apns-id", ID)
                .body(StreamBody::new(body))
                .unwrap(),
        )
    })
    .await;
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let client = gateway.token_client(&key, Duration::from_secs(1));
    let result = client
        .send(Notification::new(DEVICE, TOPIC, Payload::background()))
        .await;
    let Err(Error::Rejected(rejection)) = result else {
        panic!("lost rejection headers: {result:?}")
    };
    assert_eq!(rejection.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(rejection.apns_id.as_deref(), Some(ID));
    assert_eq!(rejection.retry_after, Some(Duration::from_secs(91)));
    assert_eq!(rejection.reason, None);
    assert_eq!(rejection.timestamp, None);
    assert!(matches!(
        client
            .send(Notification::new(DEVICE, TOPIC, Payload::body("next")))
            .await,
        Err(Error::Timeout)
    ));
}

#[cfg(feature = "pkcs12")]
#[tokio::test]
async fn pkcs12_identity_completes_a_mutual_tls_handshake() {
    use p12_keystore::{Certificate, KeyStore, KeyStoreEntry, PrivateKey, PrivateKeyChain};

    let provider = rcgen::generate_simple_self_signed(vec!["client.example".into()]).unwrap();
    let mut store = KeyStore::new();
    let key = PrivateKey::from_der(&provider.signing_key.serialize_der()).unwrap();
    let cert = Certificate::from_der(provider.cert.der()).unwrap();
    store.add_entry(
        "provider",
        KeyStoreEntry::PrivateKeyChain(PrivateKeyChain::new("key-1", key, [cert])),
    );
    let archive = store.writer("test password").write().unwrap();
    let identity = Identity::from_pkcs12(&archive, "test password").unwrap();
    let mut gateway =
        Gateway::start(Some(provider.cert.der().clone()), |_| ready(accepted())).await;
    let client = Client::builder(Environment::Sandbox)
        .endpoint(gateway.endpoint)
        .add_root_certificate(gateway.root)
        .tls_version(apns_new::TlsVersion::Tls13)
        .keep_alive_while_idle(false)
        .certificate(identity)
        .build()
        .unwrap();
    let location =
        Notification::new(DEVICE, TOPIC, Payload::new()).push_type(apns_new::PushType::Location);
    assert!(matches!(
        client.send(location).await,
        Err(Error::Invalid(_))
    ));
    client
        .send(Notification::for_certificate(
            DEVICE,
            Payload::body("hello"),
        ))
        .await
        .unwrap();
    let request = gateway.requests.try_recv().unwrap();
    assert_eq!(
        request.extensions().get::<rustls::ProtocolVersion>(),
        Some(&rustls::ProtocolVersion::TLSv1_3)
    );
    assert!(!request.headers().contains_key("authorization"));
    assert!(!request.headers().contains_key("apns-topic"));
    assert_eq!(request.headers()["apns-push-type"], "alert");
}

#[tokio::test]
async fn stream_reports_fast_responses_before_a_blocked_stream() {
    use futures_util::StreamExt;
    let gate = Arc::new(Notify::new());
    let blocked = gate.clone();
    let mut gateway = Gateway::start(None, move |request| {
        let slow = request.uri().path().ends_with("/01");
        let blocked = blocked.clone();
        async move {
            if slow {
                blocked.notified().await;
            }
            accepted()
        }
    })
    .await;
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let client = gateway.token_client(&key, Duration::from_secs(5));
    client
        .send(Notification::new(DEVICE, TOPIC, Payload::background()))
        .await
        .unwrap();
    gateway.requests.try_recv().unwrap();
    let pushes = ["01", "02"].map(|token| Notification::new(token, TOPIC, Payload::body("hi")));
    let mut results = client.send_stream(pushes, NonZeroUsize::new(2).unwrap());
    let first = timeout(Duration::from_secs(3), results.next())
        .await
        .unwrap();
    assert!(matches!(first, Some((1, Ok(_)))));
    gate.notify_one();
    assert!(matches!(results.next().await, Some((0, Ok(_)))));
    assert!(results.next().await.is_none());
}

/// Run with scripts/stress.sh. No real APNs endpoints or credentials.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "opt-in loopback load test"]
async fn stress_loopback() {
    use futures_util::StreamExt;
    use std::time::Instant;

    let count = std::env::var("APNS_STRESS_COUNT")
        .unwrap_or_else(|_| "10000".into())
        .parse::<usize>()
        .expect("invalid request count");
    let concurrency = std::env::var("APNS_STRESS_CONCURRENCY")
        .unwrap_or_else(|_| "32".into())
        .parse::<NonZeroUsize>()
        .expect("invalid concurrency");
    assert!(
        (1..=1_000_000).contains(&count),
        "requests must be 1..=1000000"
    );
    assert!(concurrency.get() <= 1024, "concurrency must be 1..=1024");

    let mut gateway = Gateway::start(None, |_| ready(accepted())).await;
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut builder = gateway.token_builder(&key).timeout(Duration::from_secs(10));
    let limit = std::env::var("APNS_STRESS_LIMIT")
        .ok()
        .map(|s| s.parse::<NonZeroUsize>().expect("invalid client limit"));
    if let Some(limit) = limit {
        builder = builder.max_in_flight(limit);
    }
    let client = builder.build().unwrap();
    let fanout = std::env::var("APNS_STRESS_FANOUT").as_deref() == Ok("1");
    let shared = fanout.then(|| {
        Payload::alert("Test", "Loopback")
            .badge(3)
            .sound("default")
            .custom("body", "x".repeat(2048))
            .unwrap()
            .into_shared()
            .unwrap()
    });
    let push = || {
        Notification::new(
            DEVICE,
            TOPIC,
            shared
                .clone()
                .unwrap_or_else(|| Payload::alert("Test", "Loopback")),
        )
    };
    client.send(push()).await.unwrap();
    gateway.requests.try_recv().unwrap();
    let started = vec![std::cell::Cell::new(None); count];
    let mut latencies = Vec::with_capacity(count);
    let mut failures = 0;
    let begin = Instant::now();
    let requests = started.iter().map(|slot| {
        slot.set(Some(Instant::now()));
        push()
    });
    let mut replies = client.send_stream(requests, concurrency);
    while let Some((index, result)) = replies.next().await {
        latencies.push(started[index].take().unwrap().elapsed());
        failures += usize::from(result.is_err());
        while gateway.requests.try_recv().is_ok() {}
    }
    let elapsed = begin.elapsed();

    assert_eq!(latencies.len(), count);
    latencies.sort_unstable();
    let percentile = |p: usize| latencies[(count * p).div_ceil(100) - 1];
    println!(
        "requests={count} fanout={fanout} concurrency={concurrency} window={} failures={failures} elapsed={elapsed:?} req/s={:.1} p50={:?} p95={:?} p99={:?}",
        limit.map_or(concurrency, |cap| cap.min(concurrency)),
        count as f64 / elapsed.as_secs_f64(),
        percentile(50),
        percentile(95),
        percentile(99)
    );
    assert_eq!(failures, 0);
}

#[tokio::test]
async fn clones_share_capacity_and_cancellation_releases_it() {
    let mut gateway = Gateway::start(None, |request| {
        let stall = request.uri().path().ends_with("/01");
        async move {
            if stall {
                pending::<()>().await;
            }
            accepted()
        }
    })
    .await;
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let client = gateway
        .token_builder(&key)
        .max_in_flight(NonZeroUsize::MIN)
        .build()
        .unwrap();
    let pulls = std::cell::Cell::new(0);
    let jobs = (0..1000).map(|_| {
        pulls.set(pulls.get() + 1);
        Notification::new("invalid", TOPIC, Payload::background())
    });
    let mut stream = client.send_stream(jobs, NonZeroUsize::MAX);
    assert!(matches!(
        futures_util::StreamExt::next(&mut stream).await,
        Some((0, Err(Error::Invalid(_))))
    ));
    drop(stream);
    assert_eq!(pulls.get(), 1);
    let other = client.clone();
    let blocked = tokio::spawn(async move {
        other
            .send(Notification::new("01", TOPIC, Payload::background()))
            .await
    });
    let first = timeout(Duration::from_secs(5), gateway.requests.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first.uri().path(), "/3/device/01");

    let second = client.send(Notification::new("02", TOPIC, Payload::background()));
    tokio::pin!(second);
    assert!(
        timeout(Duration::from_millis(100), &mut second)
            .await
            .is_err()
    );
    assert!(gateway.requests.is_empty());
    blocked.abort();
    assert!(blocked.await.unwrap_err().is_cancelled());
    timeout(Duration::from_secs(3), second)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        gateway.requests.try_recv().unwrap().uri().path(),
        "/3/device/02"
    );
}
