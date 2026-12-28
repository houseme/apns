//! APNs response metadata, rejection reasons, and per-device decisions.

use std::{
    fmt,
    time::{Duration, SystemTime},
};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use http::{HeaderMap, StatusCode, header::RETRY_AFTER};
use serde::{Deserialize, Serialize};

pub(crate) const RETRY_SECONDS: [u64; 4] = [10, 60, 300, 1800];

// The protocol uses the exact variant spelling in both directions.
macro_rules! reasons {
    ($($name:ident => $description:literal),+ $(,)?) => {
        /// The APNs `reason` string. Unknown codes retain their original spelling.
        #[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
        #[serde(from = "String")]
        #[non_exhaustive]
        pub enum ErrorReason {
            $(
                #[doc = $description]
                $name,
            )+
            /// A reason introduced by Apple or a custom endpoint.
            #[serde(untagged)]
            Unknown(String),
        }

        impl From<String> for ErrorReason {
            fn from(reason: String) -> Self {
                match reason.as_str() {
                    $(stringify!($name) => Self::$name,)+
                    // Apple's broadcast documentation uses the spaced spelling.
                    "Service Unavailable" => Self::ServiceUnavailable,
                    _ => Self::Unknown(reason),
                }
            }
        }

        impl ErrorReason {
            /// A brief explanation for known APNs reasons, suitable for diagnostics.
            pub const fn description(&self) -> Option<&'static str> {
                match self {
                    $(Self::$name => Some($description),)+
                    Self::Unknown(_) => None,
                }
            }

            /// The canonical APNs wire value.
            pub fn as_str(&self) -> &str {
                match self {
                    $(Self::$name => stringify!($name),)+
                    Self::Unknown(reason) => reason,
                }
            }
        }
    };
}

reasons! {
    BadCollapseId => "The collapse identifier is too long.",
    BadDeviceToken => "Check the device token and its environment.",
    BadExpirationDate => "The expiration time is invalid.",
    BadMessageId => "The notification identifier is invalid.",
    BadPriority => "The priority is invalid for this push.",
    BadTopic => "The topic is invalid.",
    DeviceTokenNotForTopic => "The device token belongs to another topic.",
    DuplicateHeaders => "A request header appeared more than once.",
    IdleTimeout => "The connection was idle for too long.",
    InvalidPushType => "The push type is invalid.",
    MissingDeviceToken => "The request path lacks a device token.",
    MissingTopic => "The request requires a topic.",
    PayloadEmpty => "The request has no payload.",
    TopicDisallowed => "APNs does not allow this topic.",
    BadCertificate => "APNs rejected the provider certificate.",
    BadCertificateEnvironment => "The certificate belongs to another environment.",
    ExpiredProviderToken => "The provider must refresh its authentication token.",
    Forbidden => "The provider lacks permission for this operation.",
    InvalidProviderToken => "The provider token failed validation.",
    MissingProviderToken => "Provider authentication is missing.",
    UnrelatedKeyIdInToken => "The key is incompatible with the current connection.",
    BadEnvironmentKeyIdInToken => "The provider key ID belongs to another environment.",
    BadEnvironmentKeyInToken => "The provider key belongs to another environment.",
    BadPath => "The request path is invalid.",
    MethodNotAllowed => "APNs rejected the HTTP method.",
    ExpiredToken => "The device token expired.",
    Unregistered => "The device token is no longer registered for this topic.",
    PayloadTooLarge => "The notification exceeds the payload limit.",
    TooManyProviderTokenUpdates => "Provider tokens are rotating too often.",
    TooManyRequests => "APNs is rate limiting requests.",
    InternalServerError => "An internal APNs error occurred.",
    ServiceUnavailable => "APNs is temporarily unavailable.",
    Shutdown => "The APNs server is shutting down.",
    FeatureNotEnabled => "Broadcast notifications are disabled for this topic.",
    MissingChannelId => "The channel identifier is missing.",
    BadChannelId => "The channel identifier is invalid.",
    ChannelNotRegistered => "The channel does not exist.",
    BadRequestParams => "The request contains an unknown parameter.",
    BadRequestPayload => "APNs could not parse the request payload.",
    MissingPushType => "The push type is missing.",
    CannotCreateChannelConfig => "The app reached its channel limit.",
    TopicMismatch => "The credentials do not cover this topic.",
}

impl fmt::Display for ErrorReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.as_str().escape_debug().fmt(f)
    }
}

/// An [APNs notification response](https://developer.apple.com/documentation/usernotifications/handling-notification-responses-from-apns).
///
/// An accepted request can still expire before reaching a device.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Response {
    /// HTTP status returned by APNs.
    pub status: StatusCode,
    /// Notification identifier from `apns-id`, or the `apns-request-id` of
    /// a [broadcast or channel operation](https://developer.apple.com/documentation/usernotifications/handling-error-responses-from-apns).
    pub apns_id: Option<String>,
    /// Sandbox delivery log identifier from `apns-unique-id`.
    pub apns_unique_id: Option<String>,
    /// Rejection code, if the error body supplied one.
    pub reason: Option<ErrorReason>,
    /// When APNs confirmed the token was inactive, in Unix milliseconds.
    pub timestamp: Option<u64>,
    /// Server-provided delay, parsed from a delta in seconds or an HTTP date.
    pub retry_after: Option<Duration>,
}

impl Response {
    /// Decode a notification response. An empty or malformed body never hides
    /// the HTTP status or response headers.
    pub fn from_parts(status: StatusCode, headers: &HeaderMap, body: &[u8]) -> Self {
        #[derive(Deserialize)]
        struct Rejection {
            reason: Option<ErrorReason>,
            // A malformed timestamp must not discard an actionable reason.
            timestamp: Option<serde_json::Value>,
        }

        let header = |key: &str| headers.get(key)?.to_str().ok().map(str::to_owned);
        let (reason, timestamp) = if status != StatusCode::OK
            // Serde also accepts positional struct arrays. A token decision
            // requires APNs's named fields.
            && body.trim_ascii_start().starts_with(b"{")
            && let Ok(error) = serde_json::from_slice::<Rejection>(body)
        {
            (error.reason, error.timestamp.and_then(|t| t.as_u64()))
        } else {
            (None, None)
        };
        Self {
            status,
            apns_id: header("apns-id").or_else(|| header("apns-request-id")),
            apns_unique_id: header("apns-unique-id"),
            reason,
            timestamp,
            retry_after: headers
                .get(RETRY_AFTER)
                .and_then(|value| value.to_str().ok())
                .and_then(parse_retry_after),
        }
    }

    /// Whether APNs accepted this notification (HTTP 200).
    pub fn is_success(&self) -> bool {
        self.status == StatusCode::OK
    }

    /// Whether to consider a delayed retry for this device (429 or 5xx).
    ///
    /// Respect `retry_after`. Apple recommends waiting at least 15 minutes
    /// after a 5xx. For `TooManyProviderTokenUpdates`, reuse your token and
    /// space provider token updates at least 20 minutes apart.
    pub fn is_retryable(&self) -> bool {
        (self.status == StatusCode::TOO_MANY_REQUESTS || self.status.is_server_error())
            && !matches!(
                self.reason,
                Some(
                    ErrorReason::BadDeviceToken
                        | ErrorReason::DeviceTokenNotForTopic
                        | ErrorReason::Forbidden
                        | ErrorReason::ExpiredToken
                        | ErrorReason::Unregistered
                        | ErrorReason::PayloadTooLarge
                )
            )
    }

    /// Suggested delay for one rejected device notification, for use with a queue.
    /// Pass the number of delayed retries already made, starting at zero, and
    /// the original APNs expiration in Unix seconds (if set).
    ///
    /// Delays start at 10, 60, 300 and 1800 seconds, with up to 50% jitter.
    /// Respect the server's Retry-After and allow at least 15 minutes for 5xx
    /// or 20 minutes for excessive provider token updates. Returns None on
    /// permanent failure, no-storage pushes, expiry or exhausted attempts.
    /// Check registration ownership and expiry again when the job runs.
    #[must_use]
    pub fn retry_delay(&self, retries: usize, expiration: Option<u64>) -> Option<Duration> {
        if !self.is_retryable() || expiration == Some(0) {
            return None;
        }
        let base = *RETRY_SECONDS.get(retries)?;
        let minimum = if self.reason == Some(ErrorReason::TooManyProviderTokenUpdates) {
            1200
        } else if self.status.is_server_error() {
            900
        } else {
            0
        };
        let mut random = [0; 2];
        // Lack of entropy only removes jitter, never the minimum wait.
        let _ = SystemRandom::new().fill(&mut random);
        let backoff = Duration::from_secs(base.max(minimum));
        let floor = backoff.max(self.retry_after.unwrap_or_default());
        // Add jitter above the server's minimum so throttled devices spread out.
        let fraction = f64::from(u16::from_le_bytes(random)) / f64::from(u16::MAX);
        let delay = floor.checked_add(backoff.mul_f64(fraction / 2.0))?;
        let due = SystemTime::now()
            .checked_add(delay)?
            .duration_since(SystemTime::UNIX_EPOCH)
            .ok()?;
        expiration
            .is_none_or(|expiry| due.as_secs() < expiry)
            .then_some(delay)
    }

    /// Whether APNs refused this token in the requested environment and topic.
    ///
    /// Check the environment before disabling a `BadDeviceToken` registration.
    pub fn is_invalid_token(&self) -> bool {
        matches!(
            (self.status, &self.reason),
            (StatusCode::BAD_REQUEST, Some(ErrorReason::BadDeviceToken))
                | (
                    StatusCode::GONE,
                    Some(ErrorReason::ExpiredToken | ErrorReason::Unregistered)
                )
        )
    }

    /// Whether a 410 confirms invalidation *after* this registration.
    ///
    /// Pass the latest registration time in Unix milliseconds. Missing or
    /// ambiguous timestamps leave the registration intact. Apply the update
    /// conditionally in storage to preserve a concurrent re-registration for
    /// the same device token, environment and topic.
    pub fn should_disable(&self, registered_at_ms: u64) -> bool {
        self.status == StatusCode::GONE
            && self.is_invalid_token()
            && self.timestamp.is_some_and(|at| registered_at_ms < at)
    }
}

fn parse_retry_after(value: &str) -> Option<Duration> {
    let value = value.trim();
    if value.bytes().all(|byte| byte.is_ascii_digit()) {
        return value.parse().ok().map(Duration::from_secs);
    }
    let date = httpdate::parse_http_date(value).ok()?;
    Some(date.duration_since(SystemTime::now()).unwrap_or_default())
}

impl fmt::Display for Response {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "APNs {}", self.status)?;
        if let Some(reason) = &self.reason {
            write!(f, " ({reason})")?;
        }
        Ok(())
    }
}

impl std::error::Error for Response {}

#[cfg(test)]
mod tests {
    use super::*;

    fn response(status: u16, body: &str) -> Response {
        Response::from_parts(
            StatusCode::from_u16(status).unwrap(),
            &HeaderMap::new(),
            body.as_bytes(),
        )
    }

    #[test]
    fn only_http_200_accepts_a_push_and_success_ignores_unexpected_error_data() {
        let mut headers = HeaderMap::new();
        headers.insert("APNS-ID", "notification".parse().unwrap());
        headers.insert("apns-unique-id", "sandbox".parse().unwrap());
        headers.insert("apns-request-id", "fallback".parse().unwrap());
        let accepted = Response::from_parts(StatusCode::OK, &headers, br#"{"reason":"Forbidden"}"#);
        assert!(accepted.is_success());
        assert_eq!(accepted.apns_id.as_deref(), Some("notification"));
        assert_eq!(accepted.apns_unique_id.as_deref(), Some("sandbox"));
        assert_eq!(accepted.reason, None);
        assert!(!accepted.is_retryable());
        assert!(!response(202, "").is_success());
    }

    #[test]
    fn malformed_body_or_id_does_not_lose_the_status_or_broadcast_id() {
        let mut headers = HeaderMap::new();
        headers.insert("apns-id", http::HeaderValue::from_bytes(&[0xff]).unwrap());
        headers.insert("apns-request-id", "broadcast".parse().unwrap());
        for body in [
            "",
            "not json",
            r#"{"reason":42}"#,
            r#"{"reason":"BadDeviceToken","reason":"Unregistered"}"#,
        ] {
            let rejected =
                Response::from_parts(StatusCode::SERVICE_UNAVAILABLE, &headers, body.as_bytes());
            assert_eq!(rejected.apns_id.as_deref(), Some("broadcast"));
            assert_eq!(rejected.reason, None);
            assert!(rejected.is_retryable());
            assert_eq!(rejected.status, StatusCode::SERVICE_UNAVAILABLE);
        }
    }

    #[test]
    fn reason_strings_round_trip_including_unknown_values() {
        for reason in [
            ErrorReason::InvalidPushType,
            ErrorReason::ExpiredToken,
            ErrorReason::ExpiredProviderToken,
            ErrorReason::BadEnvironmentKeyInToken,
            ErrorReason::BadEnvironmentKeyIdInToken,
            ErrorReason::UnrelatedKeyIdInToken,
            ErrorReason::ChannelNotRegistered,
            ErrorReason::Unknown("NewReason\nfrom upstream".into()),
        ] {
            let encoded = serde_json::to_string(&reason).unwrap();
            assert_eq!(
                serde_json::from_str::<String>(&encoded).unwrap(),
                reason.as_str()
            );
            assert_eq!(
                serde_json::from_str::<ErrorReason>(&encoded).unwrap(),
                reason
            );
        }
        let future = response(400, r#"{"reason":"Future\nCode","extra":true}"#);
        assert_eq!(
            future.reason,
            Some(ErrorReason::Unknown("Future\nCode".into()))
        );
        assert_eq!(future.reason.as_ref().unwrap().description(), None);
        assert_eq!(
            ErrorReason::BadDeviceToken.description(),
            Some("Check the device token and its environment.")
        );
        assert_eq!(future.to_string(), r"APNs 400 Bad Request (Future\nCode)");
        assert_eq!(
            response(503, r#"{"reason":"Service Unavailable"}"#).reason,
            Some(ErrorReason::ServiceUnavailable)
        );
    }

    #[test]
    fn disabling_requires_a_strictly_older_registration_for_the_rejected_token() {
        for reason in ["Unregistered", "ExpiredToken"] {
            let rejected = response(
                410,
                &format!(r#"{{"reason":"{reason}","timestamp":1766275200123}}"#),
            );
            assert_eq!(rejected.timestamp, Some(1_766_275_200_123));
            assert!(rejected.is_invalid_token());
            assert!(!rejected.is_retryable());
            assert!(rejected.should_disable(1_766_275_200_122));
            assert!(!rejected.should_disable(1_766_275_200_123));
            assert!(!rejected.should_disable(1_766_275_200_124));
        }
        for body in [
            r#"{"reason":"Unregistered"}"#,
            r#"{"reason":"Unregistered","timestamp":-1}"#,
            r#"{"reason":"Unregistered","timestamp":"123"}"#,
        ] {
            let rejected = response(410, body);
            assert!(rejected.is_invalid_token());
            assert!(!rejected.should_disable(0));
        }
        let bad = response(400, r#"{"reason":"BadDeviceToken","timestamp":1000}"#);
        assert!(bad.is_invalid_token());
        assert!(!bad.should_disable(1));
        assert!(!response(400, r#"{"reason":"DeviceTokenNotForTopic"}"#).is_invalid_token());
        assert!(!response(410, r#"{"reason":"Other","timestamp":1000}"#).should_disable(1));
        assert!(!response(410, r#"["Unregistered",1000]"#).should_disable(1));
        assert!(response(410, r#"  {"reason":"Unregistered","timestamp":1000}"#).should_disable(1));
    }

    #[test]
    fn transient_statuses_allow_delayed_retries_but_permanent_reasons_take_precedence() {
        for status in [429, 500, 502, 503, 599] {
            assert!(response(status, "").is_retryable());
            assert!(!response(status, r#"{"reason":"Forbidden"}"#).is_retryable());
        }
        for status in [301, 400, 403, 410, 413] {
            assert!(!response(status, "").is_retryable());
        }
        let expired = response(403, r#"{"reason":"ExpiredProviderToken"}"#);
        assert_eq!(expired.reason, Some(ErrorReason::ExpiredProviderToken));
        assert!(!expired.is_invalid_token());
    }

    #[test]
    fn retry_budget_respects_time_limits_and_apple_guidance() {
        let mut busy = response(429, r#"{"reason":"TooManyRequests"}"#);
        for (retry, minimum) in [10_u64, 60, 300, 1800].into_iter().enumerate() {
            let delay = busy.retry_delay(retry, None).unwrap();
            assert!(
                (Duration::from_secs(minimum)..=Duration::from_secs(minimum * 3 / 2))
                    .contains(&delay)
            );
        }
        assert_eq!(busy.retry_delay(4, None), None);
        assert_eq!(busy.retry_delay(0, Some(0)), None);
        assert_eq!(busy.retry_delay(0, Some(1)), None);
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        busy.retry_after = Some(Duration::from_secs(60));
        assert_eq!(busy.retry_delay(0, Some(now + 60)), None);
        let wait = busy.retry_delay(0, Some(now + 120)).unwrap();
        assert!((Duration::from_secs(60)..=Duration::from_secs(65)).contains(&wait));
        busy.retry_after = Some(Duration::from_secs(u64::MAX));
        assert_eq!(busy.retry_delay(0, None), None);
        assert_eq!(response(400, "").retry_delay(0, None), None);
        assert_eq!(
            response(503, r#"{"reason":"Unregistered"}"#).retry_delay(0, None),
            None
        );
        assert!(response(500, "").retry_delay(0, None).unwrap().as_secs() >= 900);
        assert!(
            response(429, r#"{"reason":"TooManyProviderTokenUpdates"}"#)
                .retry_delay(0, None)
                .unwrap()
                .as_secs()
                >= 1200
        );
    }

    #[test]
    fn retry_after_understands_http_dates_and_unsigned_seconds() {
        let mut headers = HeaderMap::new();
        headers.insert(RETRY_AFTER, "120".parse().unwrap());
        let limited = Response::from_parts(StatusCode::TOO_MANY_REQUESTS, &headers, b"");
        assert_eq!(limited.retry_after, Some(Duration::from_secs(120)));
        assert_eq!(
            parse_retry_after("Sun, 06 Nov 1994 08:49:37 GMT"),
            Some(Duration::ZERO)
        );
        assert_eq!(parse_retry_after("0"), Some(Duration::ZERO));
        for value in ["", "+2", "-1", "1.5", "18446744073709551616", "tomorrow"] {
            assert_eq!(parse_retry_after(value), None);
        }
    }
}
