# apns-new

[![Build](https://github.com/houseme/apns/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/houseme/apns/actions/workflows/ci.yml)
[![crates.io](https://img.shields.io/crates/v/apns-new.svg)](https://crates.io/crates/apns-new)
[![docs.rs](https://docs.rs/apns-new/badge.svg)](https://docs.rs/apns-new/)
[![License](https://img.shields.io/crates/l/apns-new)](./LICENSE)
[![Downloads](https://img.shields.io/crates/d/apns-new)](https://crates.io/crates/apns-new)

Send notifications to Apple devices from async Rust. `apns-new` uses Tokio
and HTTP/2 to deliver individual pushes, send bounded batches, and broadcast
Live Activity updates.

[Payload playground](https://houseme.github.io/apns/#playground) · [Examples](examples) · [Changelog](CHANGELOG.md) · [Releases](https://github.com/houseme/apns/releases)

## Installation

Install [apns-new](https://crates.io/crates/apns-new) from crates.io with stable Rust.

```sh
cargo add apns-new@0.1.1
cargo add tokio --features macros,rt-multi-thread
```

Or add these dependencies to `Cargo.toml`:

```toml
[dependencies]
apns-new = "0.1.1"
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

Version 0.1.1 uses AWS-LC and requires a native C toolchain. Provider keys
(`.p8`) and PEM certificates work by default. For PKCS#12 archives, run
`cargo add apns-new@0.1.1 --features pkcs12`. See the [migration notes](CHANGELOG.md#migration)
when upgrading from 0.1.0.

## Send a sandbox notification

Set `APNS_KEY_PATH` to your Apple `.p8` file and supply `APNS_TEAM_ID`,
`APNS_KEY_ID`, `APNS_TOPIC` (your app’s bundle ID), and `APNS_DEVICE_TOKEN`
(a hexadecimal sandbox token). Keep credentials outside the repository.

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

Running this example sends one real notification. **A successful response
means APNs accepted the request.** The device may receive it later or miss it
entirely. Use `Environment::Production` for TestFlight and App Store builds.

## Examples

Run these commands from a clone of the repository. The first two use a mock
client and require no Apple credentials.

| Task | Command |
| --- | --- |
| Handle per-device results as they arrive | [`cargo run --example batch`](examples/batch.rs) |
| Start a Live Activity and broadcast an update | [`cargo run --example activity`](examples/activity.rs) |
| Inspect provider-key options without sending | [`cargo run --example token -- --help`](examples/token.rs) |
| Send a sandbox push with a PEM certificate | [`cargo run --example certificate`](examples/certificate.rs) |

For a silent refresh, use `Payload::background().custom("sync", "inbox")?`.
The client sets priority 5. Adding an alert, sound, or badge changes automatic
routing to a visible notification.

## Delivery and retries

- **Reuse one client per environment and credential.** Clones share the HTTP/2
  pool and provider token cache. Avoid logging request URIs, bodies, or keys.
- **Bound total concurrency (unreleased).** Set `Client::builder(environment).max_in_flight(limit)`
  with a `NonZeroUsize` to share one limit across clones, batches and channel
  operations. Waiting counts toward the submission timeout. Cancellation
  and delayed retry sleeps release the slot. The limit also caps each stream’s input window.
- **Reuse a payload across devices (unreleased).** Call `let payload = payload.into_shared()?;`
  once, then pass `payload.clone()` to each notification. Clones reuse the
  encoded body and successful validation for the inferred push type. Selecting
  a different push type rechecks the body. Editing a clone clears its cache.
  Device tokens, headers and size limits are checked for every request.
- **Choose how to consume results.** `send_stream` yields each result with its
  input index as it completes. `send_batch` returns results in input order.
  Both limit concurrency.
- **Retry individual failures.** Delayed retries are off by default.
  `.retry_limit(2)` allows two retries for eligible 429 or 5xx responses.
  A timeout leaves delivery uncertain. Replaying a whole batch can duplicate
  successful pushes.
- **Protect new registrations.** For a 410 rejection, use
  `response.should_disable(registered_at_ms)` with the latest registration
  time in Unix milliseconds. Confirm the token, topic, and environment still
  match before disabling the device.

See Apple’s [request format](https://developer.apple.com/documentation/usernotifications/sending-notification-requests-to-apns)
and [response handling guide](https://developer.apple.com/documentation/usernotifications/handling-notification-responses-from-apns).

## Development

```sh
cargo test --locked --all-features
cargo clippy --locked --all-targets --all-features -- -D warnings
scripts/stress.sh 10000 32
APNS_STRESS_LIMIT=128 scripts/stress.sh 100000 512
APNS_STRESS_FANOUT=1 scripts/stress.sh 60000 128
```

The [load test](scripts/stress.sh) takes a request count and a concurrency
window. Set `APNS_STRESS_LIMIT` to try a smaller shared limit. Set
`APNS_STRESS_FANOUT=1` to reuse an alert with a 2 KiB custom field across
requests after warm-up. The default builds a new alert each time. Compare throughput,
failures and p50/p95/p99 on the same host. Latency starts when the stream
pulls a notification, excluding time waiting in the input iterator.
Traffic stays on a local TLS connection.

## License

[MIT](LICENSE)
