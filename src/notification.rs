use std::fmt;

use bytes::Bytes;
use http::{HeaderName, HeaderValue, Request, header::CONTENT_TYPE};
use serde_json::Value;
use uuid::Uuid;

use crate::{Error, Payload, payload::string_array};

const INVALID_BACKGROUND: &str = "background requires only content-available in aps and priority 5";

/// Device notification routing. See [Apple's push types](https://developer.apple.com/documentation/usernotifications/sending-notification-requests-to-apns).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PushType {
    /// Visible alerts, sound or badge changes.
    Alert,
    /// Silent content refresh.
    Background,
    /// A location query. Requires token authentication.
    Location,
    /// Incoming voice call.
    Voip,
    /// A change in a File Provider extension.
    FileProvider,
    /// Mobile device management. Supply the certificate's topic.
    Mdm,
    /// ActivityKit start, update or end.
    LiveActivity,
    /// Push to Talk service update.
    PushToTalk,
    /// Legacy watch complication. Supply the complete provisioned topic.
    Complication,
    /// WidgetKit widget or watch complication reload.
    Widgets,
    /// Control Center update.
    Controls,
    /// Response from a paired accessory.
    Accessory,
}

impl PushType {
    /// Value of the `apns-push-type` header.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Alert => "alert",
            Self::Background => "background",
            Self::Location => "location",
            Self::Voip => "voip",
            Self::FileProvider => "fileprovider",
            Self::Mdm => "mdm",
            Self::LiveActivity => "liveactivity",
            Self::PushToTalk => "pushtotalk",
            Self::Complication => "complication",
            Self::Widgets => "widgets",
            Self::Controls => "controls",
            Self::Accessory => "accessory",
        }
    }

    fn suffix(self) -> &'static str {
        match self {
            Self::Location => ".location-query",
            Self::Voip => ".voip",
            Self::FileProvider => ".pushkit.fileprovider",
            Self::LiveActivity => ".push-type.liveactivity",
            Self::PushToTalk => ".voip-ptt",
            Self::Widgets => ".push-type.widgets",
            Self::Controls => ".push-type.controls",
            Self::Accessory => ".push-type.accessory",
            Self::Alert | Self::Background | Self::Mdm | Self::Complication => "",
        }
    }
}

impl fmt::Display for PushType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// APNs power and delivery urgency.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Priority {
    /// Immediate delivery (10).
    High = 10,
    /// Power-aware delivery (5).
    Normal = 5,
    /// Avoid waking the device (1).
    Low = 1,
}

impl fmt::Display for Priority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        (*self as u8).fmt(f)
    }
}

/// An owned device push. The device token and notification contents are
/// excluded from debug output. Validation runs before signing or network I/O.
#[derive(Clone)]
#[must_use]
pub struct Notification {
    device: String,
    topic: Option<String>,
    payload: Payload,
    kind: PushType,
    priority: Option<Priority>,
    pub(crate) expiration: Option<u64>,
    pub(crate) retry_limit: u8,
    collapse_id: Option<String>,
    id: Option<Uuid>,
}

impl fmt::Debug for Notification {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Notification")
            .field("push_type", &self.kind)
            .field("priority", &self.priority)
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl Notification {
    /// Target a hex-encoded device token. A bundle ID is expanded with the
    /// push-type suffix when needed. Already qualified topics pass through.
    /// Supply the full provisioned topic for MDM and legacy complications.
    ///
    /// Silent, WidgetKit, MDM and Live Activity payloads are recognized by
    /// their keys. For other specialized messages, set [Self::push_type].
    pub fn new(
        device: impl Into<String>,
        topic: impl Into<String>,
        payload: impl Into<Payload>,
    ) -> Self {
        Self {
            topic: Some(topic.into()),
            ..Self::for_certificate(device, payload)
        }
    }

    /// Let APNs infer the app topic from a single-topic client certificate.
    /// Only alert and background pushes may omit the topic. Use [Self::new]
    /// for provider keys, multi-topic certificates and specialized push types.
    pub fn for_certificate(device: impl Into<String>, payload: impl Into<Payload>) -> Self {
        let payload = payload.into();
        let kind = payload.inferred_kind();
        Self {
            device: device.into(),
            topic: None,
            payload,
            kind,
            priority: None,
            expiration: None,
            retry_limit: 0,
            collapse_id: None,
            id: None,
        }
    }

    /// Select a specific routing type.
    pub fn push_type(mut self, kind: PushType) -> Self {
        self.kind = kind;
        self
    }

    /// Override the default priority. Background pushes always require 5.
    pub fn priority(mut self, priority: Priority) -> Self {
        self.priority = Some(priority);
        self
    }

    /// Set expiry in Unix seconds. Zero asks APNs to avoid storage.
    pub fn expiration(mut self, seconds: u64) -> Self {
        self.expiration = Some(seconds);
        self
    }

    /// Opt in to at most four delayed retries of explicit 429/5xx rejections.
    /// Zero (the default) returns the first rejection. No delayed retry is
    /// made after an ambiguous transport failure or a zero expiration.
    /// Waiting occupies this notification's concurrency slot. For long-lived
    /// jobs use [crate::Response::retry_delay] with your own queue instead.
    pub fn retry_limit(mut self, retries: u8) -> Self {
        self.retry_limit = retries;
        self
    }

    /// Merge updates under a single identifier of up to 64 UTF-8 bytes.
    pub fn collapse_id(mut self, id: impl Into<String>) -> Self {
        self.collapse_id = Some(id.into());
        self
    }

    /// Set a tracking UUID. APNs generates one when omitted.
    pub fn id(mut self, id: Uuid) -> Self {
        self.id = Some(id);
        self
    }

    /// Construct an unsigned request with a relative path, suitable for tests.
    /// Its URI and body contain private user data. Avoid logging the request.
    pub fn into_request(mut self) -> Result<Request<Bytes>, Error> {
        if self.device.is_empty()
            || self.device.len() % 2 != 0
            || !self.device.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(Error::Invalid(
                "expected a nonempty hexadecimal device token",
            ));
        }
        self.payload.validate_for(self.kind)?;
        match self.kind {
            PushType::Background => {
                if self.priority.is_some_and(|p| p != Priority::Normal) {
                    return Err(Error::Invalid(INVALID_BACKGROUND));
                }
                self.priority = Some(Priority::Normal);
            }
            PushType::LiveActivity if self.priority == Some(Priority::Low) => {
                return Err(Error::Invalid("Live Activities require priority 5 or 10"));
            }
            _ => {}
        }

        let mut path = String::with_capacity("/3/device/".len() + self.device.len());
        path.push_str("/3/device/");
        path.push_str(&self.device);
        let mut request = Request::post(path)
            .header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
            .header(
                HeaderName::from_static("apns-push-type"),
                HeaderValue::from_static(self.kind.as_str()),
            );
        if let Some(mut topic) = self.topic {
            if topic.is_empty() || !topic.bytes().all(|b| b.is_ascii_graphic()) {
                return Err(Error::Invalid("invalid APNs topic"));
            }
            let suffix = self.kind.suffix();
            if !topic.ends_with(suffix) {
                topic.push_str(suffix);
            }
            request = request.header(HeaderName::from_static("apns-topic"), topic);
        } else if !matches!(self.kind, PushType::Alert | PushType::Background) {
            return Err(Error::Invalid(
                "this push type requires an explicit APNs topic",
            ));
        }
        if let Some(priority) = self.priority {
            request = request.header("apns-priority", priority as u16);
        }
        if let Some(expiration) = self.expiration {
            request = request.header("apns-expiration", expiration);
        }
        if let Some(id) = self.id {
            request = request.header("apns-id", id.to_string());
        }
        if let Some(id) = self.collapse_id {
            if id.is_empty() || id.len() > 64 || id.chars().any(char::is_control) {
                return Err(Error::Invalid(
                    "collapse ID requires 1–64 bytes without control characters",
                ));
            }
            request = request.header("apns-collapse-id", id.as_bytes());
        }
        let limit = if self.kind == PushType::Voip {
            5120
        } else {
            4096
        };
        Ok(request.body(self.payload.into_bytes(limit)?)?)
    }
}

impl Payload {
    pub(crate) fn inferred_kind(&self) -> PushType {
        if let Some(kind) = self.validated_kind() {
            return kind;
        }
        let data = self.as_json();
        let aps = &data["aps"];
        if data.get("mdm").is_some() {
            PushType::Mdm
        } else if aps.get("event").is_some() {
            PushType::LiveActivity
        } else if aps["content-changed"] == true {
            PushType::Widgets
        } else if aps["content-available"] == 1 && !visible(aps) {
            PushType::Background
        } else {
            PushType::Alert
        }
    }

    // Only immutable JSON checks belong here. Priority and headers are per device.
    pub(crate) fn validate_for(&self, kind: PushType) -> Result<(), Error> {
        if self.validated_kind() == Some(kind) {
            return Ok(());
        }
        let data = self.as_json();
        let aps = &data["aps"];
        if data.get("mdm").is_some() && kind != PushType::Mdm {
            return Err(Error::Invalid("MDM payload requires the mdm push type"));
        }
        if aps.get("event").is_some() && kind != PushType::LiveActivity {
            return Err(Error::Invalid(
                "activity events require the liveactivity push type",
            ));
        }
        if aps.get("content-changed").is_some()
            && !matches!(kind, PushType::Widgets | PushType::Controls)
        {
            return Err(Error::Invalid(
                "content-changed requires widgets or controls",
            ));
        }
        match kind {
            PushType::Alert => validate_alert(aps)?,
            PushType::Background
                if aps["content-available"] != 1
                    || !aps.as_object().is_some_and(|fields| fields.len() == 1) =>
            {
                return Err(Error::Invalid(INVALID_BACKGROUND));
            }
            PushType::Mdm
                if data["mdm"].as_str().is_none_or(str::is_empty)
                    || data.as_object().is_none_or(|map| map.len() != 1) =>
            {
                return Err(Error::Invalid("MDM requires only a nonempty mdm field"));
            }
            PushType::Widgets | PushType::Controls
                if aps["content-changed"] != true
                    || visible(aps)
                    || aps.get("content-available").is_some() =>
            {
                return Err(Error::Invalid(
                    "widgets and controls require content-changed without visible or background fields",
                ));
            }
            PushType::LiveActivity => self.validate_activity()?,
            _ => {}
        }
        Ok(())
    }
}

fn visible(aps: &Value) -> bool {
    ["alert", "badge", "sound"]
        .iter()
        .any(|key| aps.get(key).is_some_and(|v| !v.is_null()))
}

// Payload::raw and Deserialize preserve unknown keys. Check the standard fields
// here whenever validating an alert route.
fn validate_alert(aps: &Value) -> Result<(), Error> {
    if !visible(aps) {
        return Err(Error::Invalid("alert requires an alert, badge or sound"));
    }
    if let Some(alert) = aps.get("alert")
        && !alert.is_string()
    {
        let fields = alert
            .as_object()
            .filter(|f| !f.is_empty())
            .ok_or(Error::Invalid(
                "expected an alert string or nonempty dictionary",
            ))?;
        for (key, value) in fields {
            let valid = match key.as_str() {
                // Legacy clients may use null for these localization fields.
                "title-loc-key" | "title-loc-args" | "action-loc-key" if value.is_null() => true,
                "title" | "subtitle" | "body" | "action" | "launch-image" | "title-loc-key"
                | "subtitle-loc-key" | "loc-key" | "action-loc-key" => value.is_string(),
                "title-loc-args" | "subtitle-loc-args" | "loc-args" => string_array(value),
                _ => true,
            };
            if !valid {
                return Err(Error::Invalid(
                    "invalid alert text or localization arguments",
                ));
            }
        }
    }
    if [
        "thread-id",
        "category",
        "target-content-id",
        "filter-criteria",
        "interruption-level",
    ]
    .iter()
    .any(|key| aps.get(key).is_some_and(|value| !value.is_string()))
    {
        return Err(Error::Invalid("expected a string for APNs alert metadata"));
    }
    let alert = &aps["alert"];
    if (aps.get("url-args").is_some() || alert.get("action").is_some())
        && !(aps["url-args"].is_array()
            && alert["title"].is_string()
            && alert["body"].is_string()
            && alert.as_object().is_some_and(|fields| {
                fields
                    .keys()
                    .all(|key| matches!(key.as_str(), "title" | "body" | "action"))
            }))
    {
        return Err(Error::Invalid(
            "Safari requires title, body, optional action and a url-args array",
        ));
    }
    if aps.get("badge").is_some_and(|badge| !badge.is_u64()) {
        return Err(Error::Invalid("badge must be a nonnegative integer"));
    }
    if let Some(sound) = aps.get("sound")
        && !sound.is_string()
        && (sound["critical"] != 1
            || !sound["name"].is_string()
            || sound.get("volume").is_some_and(|v| !unit_interval(v)))
    {
        return Err(Error::Invalid("invalid APNs sound or critical volume"));
    }
    if ["content-available", "mutable-content"]
        .iter()
        .any(|key| aps.get(key).is_some_and(|flag| flag != 1))
    {
        return Err(Error::Invalid(
            "content-available and mutable-content must be numeric 1",
        ));
    }
    if aps
        .get("relevance-score")
        .is_some_and(|v| !unit_interval(v))
    {
        return Err(Error::Invalid(
            "alert relevance-score must be between 0 and 1",
        ));
    }
    Ok(())
}

fn unit_interval(value: &Value) -> bool {
    value.as_f64().is_some_and(|v| (0.0..=1.0).contains(&v))
}
