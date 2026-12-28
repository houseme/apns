# Changelog

## [0.1.1] - 2026-12-28

### Changed

- Switched rustls and ES256 provider token signing from ring to AWS-LC.
  Building this version requires a native C toolchain.
- Made PKCS#12 support optional and disabled unused dependency features
  to reduce the default build. Provider keys (`.p8`) and PEM certificates
  remain available by default.

### Migration

**If you call `Identity::from_pkcs12`, enable the `pkcs12` feature.**
Without it, existing calls to this method will no longer compile.

```toml
[dependencies]
apns-new = { version = "0.1.1", features = ["pkcs12"] }
```

### Added

- Added a [local HTTP/2 load test](scripts/stress.sh) that reports throughput,
  failures, and p50, p95, and p99 latency without contacting Apple.
- Added CI checks for the crypto provider and both feature configurations.
  Version tags now trigger crates.io Trusted Publishing, followed by a
  GitHub Release once the new version appears in the registry.

[Release notes](https://github.com/houseme/apns/releases/tag/v0.1.1) · [API documentation](https://docs.rs/apns-new/0.1.1/)

## [0.1.0] - 2026-12-28

Initial crates.io release.

### Added

- Async APNs delivery over pooled HTTP/2 connections with Tokio and rustls,
  supporting sandbox and production environments.
- Provider key authentication with shared ES256 token caching and refresh,
  plus mutual TLS with PEM or PKCS#12 credentials.
- Typed payloads for alerts, background updates, widgets, Live Activities,
  Safari website push, and device management.
- Live Activity channel management and broadcast updates.
- Bounded concurrent delivery with ordered batch results or completion-order
  streaming, structured APNs errors, and opt-in per-device retries.
- An in-memory mock client and examples for testing without Apple credentials.

[API documentation](https://docs.rs/apns-new/0.1.0/)

[0.1.1]: https://github.com/houseme/apns/compare/0.1.0...v0.1.1
[0.1.0]: https://github.com/houseme/apns/tree/0.1.0
