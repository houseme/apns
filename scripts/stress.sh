#!/bin/sh
# Exercise the real client against the ephemeral TLS/HTTP2 test server.
set -eu
cd "$(dirname "$0")/.."
if [ "$#" -gt 2 ]; then
    echo "usage: $0 [requests] [concurrency]" >&2
    exit 2
fi
export APNS_STRESS_COUNT="${1-10000}" APNS_STRESS_CONCURRENCY="${2-32}"
exec cargo test --release --locked --test transport stress_loopback -- --exact --ignored --nocapture
