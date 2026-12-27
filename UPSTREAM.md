# APNs integration notes

`apns-new` has its own Rust API. The review compared all 64 [a2 pull requests](https://github.com/reown-com/a2/pulls?q=is%3Apr)
available in the snapshot, including their descriptions and Git heads, against
[a2 at b0eb7d5](https://github.com/reown-com/a2/tree/b0eb7d5c7f033ec0b4d340b29990a6ef9b21fa40).
The tables group related changes and record the design decisions for this crate.
Statuses reflect the a2 snapshot on 2026-12-27 UTC. Pull requests may change after review.

## Open in a2 (15)

| PRs | Decision |
| --- | --- |
| [#85](https://github.com/reown-com/a2/pull/85) | Synchronize provider token generation and expiry checks across clones. Concurrent callers share a cached signature. |
| [#87](https://github.com/reown-com/a2/pull/87) | Reuse pooled HTTP/2 connections. Set the pool cutoff, PING interval and idle PING behavior independently. |
| [#88](https://github.com/reown-com/a2/pull/88) | Encode notification grouping as `aps.thread-id`, independently of the transport collapse identifier. |
| [#90](https://github.com/reown-com/a2/pull/90), [#91](https://github.com/reown-com/a2/pull/91) | Support a TLS 1.2 override for certificate compatibility and a rustls client certificate resolver for external signers. |
| [#92](https://github.com/reown-com/a2/pull/92), [#109](https://github.com/reown-com/a2/pull/109) | Map `complication` and `widgets` to distinct push types. The [WidgetKit PR head](https://github.com/reown-com/a2/commit/6b6be0a1be52c85daed80735efc092e8f44df54d) also adds an environment key error and preserves unrecognized reasons. Keep those reasons intact. |
| [#93](https://github.com/reown-com/a2/pull/93), [#100](https://github.com/reown-com/a2/pull/100) | Use `api.sandbox.push.apple.com` for sandbox requests. A custom endpoint permits testing against a local APNs stand-in. |
| [#94](https://github.com/reown-com/a2/pull/94) | Distinguish `InvalidPushType` and `ExpiredToken`. The latter concerns the device and differs from `ExpiredProviderToken`. |
| [#96](https://github.com/reown-com/a2/pull/96), [#98](https://github.com/reown-com/a2/pull/98) | Use the ring and Tokio versions resolved in this crate’s lockfile. Skip the historical lockfile patches. |
| [#97](https://github.com/reown-com/a2/pull/97) | Exclude this native TLS backend and its dependency updates entirely. |
| [#102](https://github.com/reown-com/a2/pull/102), [#103](https://github.com/reown-com/a2/pull/103) | Use the Rust 2024 edition with owned payloads and test with the current stable toolchain. Accept string inputs ergonomically without propagating payload lifetimes into application tasks. |

## Closed without merging in a2 (7)

| PRs | Decision |
| --- | --- |
| [#8](https://github.com/reown-com/a2/pull/8), [#10](https://github.com/reown-com/a2/pull/10) | The borrowing experiments reduce some allocations but constrain stored messages. Prefer owned values for asynchronous sends. |
| [#49](https://github.com/reown-com/a2/pull/49) | Retain the useful parts of this proposal through payload deserialization, localized alerts and separate PEM credentials. |
| [#95](https://github.com/reown-com/a2/pull/95) | Exclude the same native dependency as in the later update. |
| [#105](https://github.com/reown-com/a2/pull/105) | Use `rustls-pki-types` for PEM input and Rust 2024. Keep a lockfile for reproducible checks. |
| [#106](https://github.com/reown-com/a2/pull/106), [#107](https://github.com/reown-com/a2/pull/107) | The first changes fork branding. The second includes the fork’s PKCS#12, connection and payload work. Adopt the relevant behaviors under `apns-new` with ring as the cryptographic provider. |

## Merged in a2 (42)

| PRs | Decision |
| --- | --- |
| [#1](https://github.com/reown-com/a2/pull/1), [#22](https://github.com/reown-com/a2/pull/22), [#30](https://github.com/reown-com/a2/pull/30), [#52](https://github.com/reown-com/a2/pull/52), [#61](https://github.com/reown-com/a2/pull/61), [#75](https://github.com/reown-com/a2/pull/75), [#77](https://github.com/reown-com/a2/pull/77) | Use asynchronous Hyper 1 with Tokio, explicit networking support, HTTP/2 and ALPN. |
| [#2](https://github.com/reown-com/a2/pull/2), [#32](https://github.com/reown-com/a2/pull/32), [#44](https://github.com/reown-com/a2/pull/44), [#62](https://github.com/reown-com/a2/pull/62) | Sign ES256 provider tokens from a P-256 key and cache them across requests. Use ring for signing and for rustls. |
| [#3](https://github.com/reown-com/a2/pull/3), [#7](https://github.com/reown-com/a2/pull/7), [#57](https://github.com/reown-com/a2/pull/57), [#71](https://github.com/reown-com/a2/pull/71) | Support mutable content, cloneable messages, Safari action and URL arguments, critical sound dictionaries and custom data. |
| [#11](https://github.com/reown-com/a2/pull/11), [#28](https://github.com/reown-com/a2/pull/28), [#47](https://github.com/reown-com/a2/pull/47), [#79](https://github.com/reown-com/a2/pull/79) | Preserve rejection reasons in diagnostics, use nonrecursive error formatting and return errors for invalid requests. |
| [#13](https://github.com/reown-com/a2/pull/13), [#35](https://github.com/reown-com/a2/pull/35), [#64](https://github.com/reown-com/a2/pull/64), [#72](https://github.com/reown-com/a2/pull/72) | Use an explicit topic or opt into APNs topic inference for a single-topic certificate. Accept PEM components and support payload deserialization. Compile the examples with the library. |
| [#25](https://github.com/reown-com/a2/pull/25), [#43](https://github.com/reown-com/a2/pull/43) | Favor messages that an async task can own. No dependency on the historical service trait or borrowed builder hierarchy. |
| [#29](https://github.com/reown-com/a2/pull/29), [#48](https://github.com/reown-com/a2/pull/48), [#56](https://github.com/reown-com/a2/pull/56), [#63](https://github.com/reown-com/a2/pull/63), [#83](https://github.com/reown-com/a2/pull/83), [#84](https://github.com/reown-com/a2/pull/84) | Resolve current dependencies together. Historical release metadata, edition migrations and version pins belong to their original branches. |
| [#36](https://github.com/reown-com/a2/pull/36), [#37](https://github.com/reown-com/a2/pull/37), [#38](https://github.com/reown-com/a2/pull/38) | Keep test utilities out of runtime dependencies and omit obsolete I/O adapters. |
| [#41](https://github.com/reown-com/a2/pull/41), [#74](https://github.com/reown-com/a2/pull/74), [#80](https://github.com/reown-com/a2/pull/80) | Model the push type as a copyable enum and support per-request priority. |
| [#45](https://github.com/reown-com/a2/pull/45), [#53](https://github.com/reown-com/a2/pull/53), [#54](https://github.com/reown-com/a2/pull/54), [#78](https://github.com/reown-com/a2/pull/78) | Carry forward linting and CI checks. Repository ownership and the platform matrix are local maintenance decisions. |
| [#81](https://github.com/reown-com/a2/pull/81) | Configure request deadlines independently of connection pool lifetime. |

## Other references

- [threema-ch/apns-h2 at f21f71d](https://github.com/threema-ch/apns-h2/tree/f21f71d8d8de4035168a3047caaf4123118549e0)
  informed PKCS#12 import, duration-based configuration, subtitle localization,
  interruption levels and Live Activity fields such as the dismissal date.
  Keep the APNs request ID and sandbox delivery log identifier distinct.
- [riseno/laravel-push-notifications at f8803ef](https://github.com/riseno/laravel-push-notifications/tree/f8803efb6ed4b9b9a87350b1d8005e36998dc115)
  informed environment parsing, the provider-key test command, bounded
  per-device delivery and queue scheduling. `send_stream` reports results
  as requests finish. `retry_limit` opts a push into delayed retries and
  `retry_delay` lets a queue apply the same policy externally.
  We respect [Apple’s retry guidance](https://developer.apple.com/documentation/usernotifications/handling-notification-responses-from-apns)
  when it requires longer waits. A timeout has an unknown outcome, so an
  application decides whether to replay it. `should_disable` requires a
  dated 410 for an older registration. The application owns the registry,
  durable queue, cross-server coordination and framework events.

All three reference projects use the MIT license. See the notices from
[WalletConnect](https://github.com/reown-com/a2/blob/b0eb7d5c7f033ec0b4d340b29990a6ef9b21fa40/LICENSE),
[Threema](https://github.com/threema-ch/apns-h2/blob/f21f71d8d8de4035168a3047caaf4123118549e0/LICENSE)
and [Ryan Chan](https://github.com/riseno/laravel-push-notifications/blob/f8803efb6ed4b9b9a87350b1d8005e36998dc115/LICENSE).
