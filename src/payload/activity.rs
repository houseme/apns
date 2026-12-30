use std::fmt;

use serde::Serialize;
use serde_json::{Value, json};

use super::{Alert, BODY, Payload, PayloadError, SUBTITLE, TITLE, string_array};

/// An [ActivityKit push](https://developer.apple.com/documentation/activitykit/starting-and-updating-live-activities-with-activitykit-push-notifications).
/// Dates are Unix seconds. Supply dictionaries or serializable Rust structs
/// matching the app's ActivityKit types.
///
/// ```
/// use apns_new::{Alert, LiveActivity};
/// use serde_json::json;
///
/// let payload = LiveActivity::start(
///     1_800_000_000,
///     json!({"minutesRemaining": 7}),
///     "RideAttributes",
///     json!({"line": "B"}),
///     Alert::new().title("Board now").body("Platform 2"),
/// )?.input_push_token()?.into_payload();
/// assert_eq!(payload.as_json()["aps"]["event"], "start");
/// # Ok::<(), apns_new::PayloadError>(())
/// ```
#[derive(Clone, PartialEq, Serialize)]
#[serde(transparent)]
#[must_use]
pub struct LiveActivity {
    payload: Payload,
}

impl fmt::Debug for LiveActivity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LiveActivity").finish_non_exhaustive()
    }
}

impl From<LiveActivity> for Payload {
    fn from(activity: LiveActivity) -> Self {
        activity.into_payload()
    }
}

fn dictionary(name: &'static str, value: impl Serialize) -> Result<Value, PayloadError> {
    let value = serde_json::to_value(value)?;
    if !value.is_object() {
        return Err(PayloadError::InvalidActivity(name));
    }
    Ok(value)
}

impl LiveActivity {
    fn event(event: &str, timestamp: u64, state: impl Serialize) -> Result<Self, PayloadError> {
        let state = dictionary("content-state", state)?;
        Ok(Self {
            payload: Payload::new()
                .field("event", event)
                .field("timestamp", timestamp)
                .field("content-state", state),
        })
    }

    /// Start a Live Activity on a device using its push-to-start token.
    /// Both the attributes and the dynamic state must serialize to objects.
    pub fn start(
        timestamp: u64,
        state: impl Serialize,
        attributes_type: impl Into<String>,
        attributes: impl Serialize,
        alert: Alert,
    ) -> Result<Self, PayloadError> {
        let attributes_type = attributes_type.into();
        if attributes_type.trim().is_empty() {
            return Err(PayloadError::InvalidActivity("attributes-type"));
        }
        let mut activity = Self::event("start", timestamp, state)?;
        activity.payload = activity
            .payload
            .field("attributes-type", attributes_type)
            .field("attributes", dictionary("attributes", attributes)?);
        activity.alert(alert)
    }

    /// Update a running Live Activity on a device or channel.
    pub fn update(timestamp: u64, state: impl Serialize) -> Result<Self, PayloadError> {
        Self::event("update", timestamp, state)
    }

    /// End a Live Activity with its final content state.
    pub fn end(timestamp: u64, state: impl Serialize) -> Result<Self, PayloadError> {
        Self::event("end", timestamp, state)
    }

    /// Set or replace the ActivityKit alert. This also replaces any previous
    /// alert sound. Localized lines use ActivityKit's nested dictionary format.
    pub fn alert(mut self, alert: Alert) -> Result<Self, PayloadError> {
        let Alert(mut fields) = alert;
        for (line, key, args) in [TITLE, SUBTITLE, BODY] {
            if let Some(resource) = fields.remove(key) {
                let mut localized = json!({"loc-key": resource});
                if let Some(values) = fields.remove(args) {
                    localized["loc-args"] = values;
                }
                fields.insert(line.into(), localized);
            }
        }
        if !fields.contains_key("title") && !fields.contains_key("body") {
            return Err(PayloadError::InvalidActivity("alert"));
        }
        self.payload = self.payload.field("alert", Value::Object(fields));
        Ok(self)
    }

    /// Set a sound inside an existing ActivityKit alert.
    pub fn alert_sound(mut self, name: impl Into<String>) -> Result<Self, PayloadError> {
        if !self.payload.as_json()["aps"]["alert"].is_object() {
            return Err(PayloadError::InvalidActivity("alert"));
        }
        self.payload = self
            .payload
            .edit(|json| json["aps"]["alert"]["sound"] = Value::String(name.into()));
        Ok(self)
    }

    /// Have the device request an update token on start (iOS 18 or later).
    /// A channel and token cannot be requested together.
    pub fn input_push_token(mut self) -> Result<Self, PayloadError> {
        let aps = &self.payload.as_json()["aps"];
        if aps["event"] != "start" || aps.get("input-push-channel").is_some() {
            return Err(PayloadError::InvalidActivity("input-push-token"));
        }
        self.payload = self.payload.field("input-push-token", 1);
        Ok(self)
    }

    /// Subscribe to a channel on start (iOS 18 or later).
    /// A channel and token cannot be requested together.
    pub fn input_push_channel(mut self, id: impl Into<String>) -> Result<Self, PayloadError> {
        let id = id.into();
        let aps = &self.payload.as_json()["aps"];
        if !crate::broadcast::valid_channel(&id)
            || aps["event"] != "start"
            || aps.get("input-push-token").is_some()
        {
            return Err(PayloadError::InvalidActivity("input-push-channel"));
        }
        self.payload = self.payload.field("input-push-channel", id);
        Ok(self)
    }

    /// Specify when the data becomes out of date.
    pub fn stale_date(mut self, timestamp: u64) -> Self {
        self.payload = self.payload.field("stale-date", timestamp);
        self
    }

    /// Set when to dismiss an ended Live Activity. Only valid for end events.
    pub fn dismissal_date(mut self, timestamp: u64) -> Result<Self, PayloadError> {
        if self.payload.as_json()["aps"]["event"] != "end" {
            return Err(PayloadError::InvalidActivity("dismissal-date"));
        }
        self.payload = self.payload.field("dismissal-date", timestamp);
        Ok(self)
    }

    /// Rank competing Live Activities using any finite score.
    pub fn relevance_score(mut self, score: f64) -> Result<Self, PayloadError> {
        if !score.is_finite() {
            return Err(PayloadError::InvalidRelevance);
        }
        self.payload = self.payload.field("relevance-score", score);
        Ok(self)
    }

    /// Finish the body for a liveactivity push.
    pub fn into_payload(self) -> Payload {
        self.payload
    }
}

impl Payload {
    // Raw and deserialized payloads can bypass the typed constructors.
    pub(crate) fn validate_activity(&self) -> Result<(), crate::Error> {
        let aps = &self.as_json()["aps"];
        if !aps["timestamp"].is_u64() || !aps["content-state"].is_object() {
            return Err(crate::Error::Invalid(
                "expected Live Activity timestamp and content-state",
            ));
        }
        if self.as_json().get("mdm").is_some() || aps.get("content-changed").is_some() {
            return Err(crate::Error::Invalid(
                "mixed push types in Live Activity payload",
            ));
        }
        if aps.get("stale-date").is_some_and(|v| !v.is_u64())
            || aps.get("relevance-score").is_some_and(|v| !v.is_number())
        {
            return Err(crate::Error::Invalid(
                "invalid Live Activity stale-date or relevance-score",
            ));
        }
        if let Some(alert) = aps.get("alert") {
            let valid_line = |line: &Value| {
                line.is_string()
                    || (line["loc-key"].is_string()
                        && line.get("loc-args").is_none_or(string_array))
            };
            if (alert.get("title").is_none() && alert.get("body").is_none())
                || alert.get("sound").is_some_and(|sound| !sound.is_string())
                || ["title", "subtitle", "body"]
                    .iter()
                    .any(|key| alert.get(key).is_some_and(|line| !valid_line(line)))
            {
                return Err(crate::Error::Invalid("invalid Live Activity alert"));
            }
        }
        let token = aps.get("input-push-token");
        let channel = aps.get("input-push-channel");
        match aps["event"].as_str() {
            Some("start") => {
                if aps["attributes-type"]
                    .as_str()
                    .is_none_or(|s| s.trim().is_empty())
                    || !aps["attributes"].is_object()
                    || aps.get("alert").is_none()
                    || token.is_some_and(|v| v != 1)
                    || channel
                        .is_some_and(|v| !v.as_str().is_some_and(crate::broadcast::valid_channel))
                    || (token.is_some() && channel.is_some())
                {
                    return Err(crate::Error::Invalid("invalid Live Activity start fields"));
                }
            }
            Some("update" | "end") if token.is_none() && channel.is_none() => {}
            _ => {
                return Err(crate::Error::Invalid(
                    "invalid Live Activity event or update destination",
                ));
            }
        }
        if aps
            .get("dismissal-date")
            .is_some_and(|v| !v.is_u64() || aps["event"] != "end")
        {
            return Err(crate::Error::Invalid(
                "dismissal-date requires a Unix timestamp and an end event",
            ));
        }
        Ok(())
    }
}
