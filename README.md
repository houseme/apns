# apns-new

[crates.io](https://crates.io/crates/apns-new) · [API docs](https://docs.rs/apns-new) · [Releases](https://github.com/houseme/apns/releases) · [Website & payload playground · 中 / EN](https://houseme.github.io/apns/) · [Examples](examples) · [Upstream PR review](UPSTREAM.md) · [CI](https://github.com/houseme/apns/actions/workflows/ci.yml)

Send Apple push notifications from Rust with Tokio, HTTP/2 and rustls. A cloned
client shares its connection pool and signing cache. You get an individual
result for each push, including APNs identifiers, rejection reasons and retry timing.

## Quickstart

These examples follow the current `main` branch. Use stable Rust and the
Git dependency below for the latest API. Check the versioned API docs when
using the published crate. AWS-LC builds require a native C toolchain.

```toml
[dependencies]
apns-new = { git = "https://github.com/houseme/apns" }
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

The [provider key example](examples/token.rs) reads an unencrypted Apple
`.p8` file from `APNS_KEY_PATH`. Set `APNS_TEAM_ID`, `APNS_KEY_ID`,
`APNS_DEVICE_TOKEN` and `APNS_TOPIC` (the app bundle ID). Keep keys outside
the checkout and use a device token issued for this app in the sandbox.

```rust
use apns_new::{Client, Environment, Notification, Payload, TokenAuth};
use std::{env::var, fs};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let key = fs::read(var("APNS_KEY_PATH")?)?;
    let auth = TokenAuth::new(&var("APNS_TEAM_ID")?, &var("APNS_KEY_ID")?, &key)?;
    let client = Client::token(Environment::Sandbox, auth)?;
    let notification = Notification::new(
        var("APNS_DEVICE_TOKEN")?,
        var("APNS_TOPIC")?,
        Payload::alert("Build complete", "Ready to test.").sound("default"),
    );
    let response = client.send(notification).await?;
    println!("APNs ID = {:?}", response.apns_id);
    Ok(())
}
```

### Test a device from the terminal

Run `cargo run --example token -- --help` without credentials. The commands
below each send **one real push**. Use test data only. Arguments can appear
in shell history. Keep tokens and keys out of the command line.

```sh
export APNS_ENVIRONMENT=sandbox
cargo run --example token -- --title "Dispatch" --body "Your order shipped"
cargo run --example token -- --background --data '{"sync":"inbox"}'
```

The example accepts either `APNS_KEY_PATH` or `APNS_PRIVATE_KEY` containing
the PEM text, including literal `\n` line breaks. The default environment
is sandbox. `development` is the equivalent entitlement spelling.
Choose `production` explicitly for a TestFlight or App Store token.

The [certificate example](examples/certificate.rs) uses the sandbox. Enable
`--features pkcs12` for .p12 files. PEM and .p8 work by default. Provide
`APNS_P12_PATH` and `APNS_P12_PASSWORD` for PKCS#12, or `APNS_CERT_PATH`
and `APNS_KEY_PATH` for a PEM chain and private key. With a single-topic
certificate, omit `APNS_TOPIC` for an ordinary alert or background push.
In Rust, use `Notification::for_certificate(device, payload)` for this case.
Provider keys, multi-topic certificates and specialized pushes need an
explicit topic.

## Choose the payload and route

| Purpose | Start with | Delivery details |
| --- | --- | --- |
| Visible notification | `Payload::alert(title, body)` or `Payload::body(body)` | Add badge, named or critical sound, category, thread ID, interruption level, Focus filter or custom data. |
| Localized notification | `Payload::from_alert(Alert::new().localized_body("ORDER_READY", &["42"]))` | Title, subtitle and body each support localization arguments. |
| Silent refresh | `Payload::background().custom("sync", "inbox")?` | Use only `content-available` inside `aps` and place custom data at the top level. Silent pushes use priority 5. Adding a visible field changes automatic routing to alert. |
| Widget or control | `Payload::widgets()` | Uses widgets. For controls, call `.push_type(PushType::Controls)` on the notification. |
| Live Activity | `LiveActivity::start`, `update`, `end` | Supply the start or update token and the app's ActivityKit state. |
| Web notification | `Payload::web(title, body, action, &["42"])` | Legacy Safari website push. Pass an empty action to use Safari's default button. |
| Device management | `Payload::mdm(push_magic)` | Supply the exact MDM certificate topic. |
| Specialized push | `Payload::raw(json)?` | Choose `Voip`, `PushToTalk`, `Location`, `FileProvider`, `Accessory` or `Complication` explicitly. |

Pass an even-length hexadecimal token to `Notification::new`. The client
doesn't assume a fixed token length. It adds the required topic suffix for
specialized push types unless already present. Supply the full provisioned
topic for legacy complications. Your application is responsible for the
appropriate entitlement, push token, authentication method and app-specific
JSON schema. A location push requires token authentication.

`Notification::into_request` validates and builds an unsigned request for
inspection. The device token is in the URI. Avoid logging requests, headers
or bodies. The limit is 4,096 bytes of compact JSON for ordinary device
notifications and 5,120 bytes for VoIP or broadcast. Collapse identifiers
are limited to 64 bytes. Use `.expiration(0)` to request no storage or pass
a Unix timestamp in seconds. Pass a UUID to `.id(...)` for correlation.

## Credentials and connection lifecycle

- Construct a client once per environment and credential. Use
  `Environment::Production` for App Store and TestFlight tokens. Rebuild the
  client when changing provider credentials.
- `TokenAuth` signs ES256 JWTs with AWS-LC and refreshes its cache after 50
  minutes. A 403 `ExpiredProviderToken` triggers one refresh and resubmission
  inside the original deadline. A late response cannot evict a newer token.
- `Client::builder` accepts a provider key, a certificate or a rustls
  `ResolvesClientCert` for handshake-time selection. TLS 1.2 and 1.3 are
  enabled by default. `TlsVersion::Tls12` is available for legacy deployments.
- The deadline defaults to 20 seconds per submission including a provider
  token refresh. The pool keeps idle connections and sends hourly PINGs by
  default. Set `keep_alive_while_idle(false)` to probe only when requests
  are active or `keep_alive_interval(None)` to disable PINGs. Configure pool
  lifetime independently with `pool_idle_timeout`.
- The custom `endpoint` override applies to **all** services. Only configure
  a trusted HTTPS origin. It receives credentials and private data. Redirects
  are never followed. Add a DER trust anchor with `add_root_certificate`.
- TLS uses rustls with the explicit aws-lc-rs provider and WebPKI roots. The
  dependency check covers normal, build, test and target-specific crates.
  It rejects OpenSSL and native TLS backends.

## Batch results and retries

Use `send_stream` for large inputs. It pulls lazily and yields each
`(input_index, result)` on completion, so one slow device cannot delay
handling a faster device's reply. Poll it with `futures_util::StreamExt`.
Use `send_batch` to collect the same results in input order. Both accept
an iterator and a nonzero concurrency bound. The [batch example](examples/batch.rs)
handles mixed results without credentials.

Delayed retries are **off by default**. Set `notification.retry_limit(2)` to
retry an explicitly rejected device push up to twice. The client reuses the
encoded body and any provided notification ID. It never repeats a successful
device's push or automatically retries an uncertain transport failure.
Delays start at 10, 60, 300 and 1800 seconds (four retries maximum), subject
to Retry-After, a 15-minute minimum for 5xx and 20 minutes for excessive
provider token updates. Jitter adds up to half the backoff. A zero expiration
disables delayed retries. The client checks expiry before and after waiting.

Each delayed retry gets a fresh request deadline. Backoff occupies one
concurrency slot. Wrap the send in `tokio::time::timeout` to cap total time.
For durable delivery, leave inline retries off and use
`response.retry_delay(retries_already_made, expiration)` to schedule the
specific device in your queue. Recheck ownership, registration, topic,
environment and expiration at dispatch. Never retry an entire partial batch.

- HTTP 200 means APNs accepted the notification. Delivery can still be
  delayed or dropped. Record `apns_id` for correlation and `apns_unique_id`
  for sandbox delivery logs when present.
- Match `Error::Rejected(response)`. Unknown reason strings are preserved.
  `response.is_retryable()` identifies transient rejections. Schedule only the
  affected items, honor `retry_after` and expiration, and use backoff. Apple
  recommends waiting at least 15 minutes after 5xx responses. If an error
  body stalls, is truncated or exceeds the limit, the response retains the
  HTTP status, identifiers and retry delay. No partial reason is acted upon.
- `response.should_disable(registered_at_ms)` checks a 410 device rejection
  against registration time in **milliseconds**. Compare against the current
  record for that exact token, topic and environment in the same database
  transaction. For `BadDeviceToken`, check the environment and token format.
- A timeout or broken connection can have an unknown outcome. The client
  leaves durable queues and deduplication to the application.

## Live Activity broadcasts

[The activity example](examples/activity.rs) creates a simulated channel,
starts an activity with a channel subscription and publishes a score update.
For live use, enable broadcasting in the app's capabilities, persist the
channel ID by environment and bundle ID, and reuse it for the event.

- `create_channel` chooses `StoragePolicy::None` or `MostRecent`. The policy
  is fixed at creation. Use expiration zero with no storage.
- `read_channel` and `list_channels` inspect the channels for an app.
- `broadcast` accepts updates and end events. Use priority 5 or 10 as
  specified by ActivityKit. Send start events directly to devices.
- `delete_channel` permanently removes a channel. Stored messages may still arrive.

## Local HTTP/2 load test

From a checkout, run the optimized loopback test. The two positional arguments
are the number of requests and the maximum number in flight.

```sh
scripts/stress.sh           # 10,000 requests, concurrency 32
scripts/stress.sh 50000 64
```

The test generates a provider key and TLS certificate in memory, connects
only to localhost, and warms one HTTP/2 connection before measuring.
No Apple credentials are read and no devices receive a push. The report
shows completions per second, failures and p50/p95/p99 latency from
notification construction through receipt of the response. A missing or
failed request fails the run. The server shares the host with the client,
so these results describe local throughput, not Apple's delivery capacity.

Limits are 1–1,000,000 requests and 1–1,024 concurrent operations. Without a
POSIX shell, run the default workload directly with Cargo.

```sh
cargo test --release --locked --test transport stress_loopback -- --exact --ignored --nocapture
```

## Development

```sh
cargo run --example batch
cargo run --example activity
cargo fmt --all --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked --all-features
cargo test --locked --examples
cargo doc --locked --all-features --no-deps
cargo tree --locked --all-features --target all
cargo package --locked
```

Both local examples use `Client::mock`. Integration tests generate temporary
keys in memory and open loopback TLS sockets. Tests need no Apple account.
The static site lives in [docs/index.html](docs/index.html) and [docs/asset](docs/asset).

## References and license

See Apple's [device requests](https://developer.apple.com/documentation/usernotifications/sending-notification-requests-to-apns),
[response handling](https://developer.apple.com/documentation/usernotifications/handling-notification-responses-from-apns),
[ActivityKit push guide](https://developer.apple.com/documentation/activitykit/starting-and-updating-live-activities-with-activitykit-push-notifications)
and [channel management](https://developer.apple.com/documentation/usernotifications/sending-channel-management-requests-to-apns).
The [integration notes](UPSTREAM.md) trace the design to a2, apns-h2 and
laravel-push-notifications. This crate has its own public API.

[MIT license](LICENSE)

## Publishing apns-new

In [crates.io Trusted Publishing](https://crates.io/docs/trusted-publishing),
register GitHub owner `houseme`, repository `apns`, workflow filename
`release.yml` and environment `release`. Keep the environment restricted
to version tags. The workflow requests a temporary token only in the publish
job. No long-lived registry secret is needed.

1. Merge a new, unpublished package version into `main`.
2. Run [Release](https://github.com/houseme/apns/actions/workflows/release.yml)
   manually to rehearse the checks without publishing.
3. Create and push a new tag named `v<package-version>` on the merged
   commit. Moving an existing tag does not trigger publishing.
4. The [release workflow](.github/workflows/release.yml) checks the exact
   version, ancestry, CI and Cargo dry run before using OIDC to publish.
5. After the version is visible and not yanked in the crates.io index,
   a separate job verifies the tag still points to the checked commit and
   creates the GitHub Release with generated notes and versioned links.
   SemVer prereleases are marked as prereleases on GitHub.

If the registry upload succeeded but the GitHub Release failed, rerun
only the failed job. Never move the tag or republish an existing version.
Manual dispatch skips both write jobs.
