//! Owned APNs payloads. Delivery headers and device tokens stay outside the JSON body.

use std::{fmt, io, sync::Arc};

use bytes::Bytes;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::{Error, PushType};

mod activity;
pub use activity::LiveActivity;

#[cfg(test)]
mod tests;

/// A failure while constructing an APNs payload.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum PayloadError {
    /// The root must be an object and `aps`, when present, must be an object.
    #[error("expected a payload dictionary with a dictionary for aps if supplied")]
    InvalidDictionary,
    /// Application data cannot replace the Apple-defined envelope.
    #[error("aps and mdm are reserved payload keys")]
    ReservedKey,
    /// A value supplied by the caller could not be serialized.
    #[error("could not serialize payload data")]
    Serialization(#[from] serde_json::Error),
    /// Critical sound volume must be in the closed interval from zero to one.
    #[error("expected a finite critical sound volume from 0 to 1")]
    InvalidVolume,
    /// Scores must be finite. Ordinary notifications also require a unit interval.
    #[error("invalid relevance score for this notification")]
    InvalidRelevance,
    /// A Live Activity field is missing, malformed or incompatible with the event.
    #[error("invalid Live Activity field: {0}")]
    InvalidActivity(&'static str),
}

/// How prominently the system should present a notification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum InterruptionLevel {
    /// Add quietly to Notification Center.
    Passive,
    /// Present normally.
    Active,
    /// Request immediate presentation subject to the user's settings.
    TimeSensitive,
    /// Request a critical alert. Requires the critical alerts entitlement.
    Critical,
}

/// A named sound or a critical sound dictionary.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(transparent)]
pub struct Sound(Value);

impl Sound {
    /// Play a named sound, or use `"default"` for the system sound.
    pub fn named(name: impl Into<String>) -> Self {
        Self(Value::String(name.into()))
    }

    /// Request a critical alert with a volume from 0 to 1, or `None` to omit it.
    /// Requires the critical alerts entitlement.
    pub fn critical(
        name: impl Into<String>,
        volume: impl Into<Option<f64>>,
    ) -> Result<Self, PayloadError> {
        let mut sound = json!({"critical": 1, "name": name.into()});
        if let Some(volume) = volume.into() {
            if !(0.0..=1.0).contains(&volume) {
                return Err(PayloadError::InvalidVolume);
            }
            sound["volume"] = volume.into();
        }
        Ok(Self(sound))
    }
}

impl From<String> for Sound {
    fn from(name: String) -> Self {
        Self::named(name)
    }
}

impl From<&str> for Sound {
    fn from(name: &str) -> Self {
        Self::named(name)
    }
}

/// A dictionary alert. For each line the most recent literal or localized
/// setter wins. Use [`Payload::from_alert`] to include it in a notification.
#[derive(Clone, Default, PartialEq, Serialize)]
#[serde(transparent)]
#[must_use]
pub struct Alert(Map<String, Value>);

impl fmt::Debug for Alert {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Alert").finish_non_exhaustive()
    }
}

// The body localization keys use "loc-*" without a "body-" prefix.
const TITLE: (&str, &str, &str) = ("title", "title-loc-key", "title-loc-args");
const SUBTITLE: (&str, &str, &str) = ("subtitle", "subtitle-loc-key", "subtitle-loc-args");
const BODY: (&str, &str, &str) = ("body", "loc-key", "loc-args");

pub(crate) fn string_array(value: &Value) -> bool {
    value
        .as_array()
        .is_some_and(|args| args.iter().all(Value::is_string))
}

impl Alert {
    /// Start with no lines set.
    pub fn new() -> Self {
        Self::default()
    }

    fn literal(mut self, (line, key, args): (&str, &str, &str), text: String) -> Self {
        self.0.remove(key);
        self.0.remove(args);
        self.0.insert(line.into(), Value::String(text));
        self
    }

    fn localized(
        mut self,
        (line, key, args): (&str, &str, &str),
        resource: String,
        values: &[&str],
    ) -> Self {
        self.0.remove(line);
        self.0.insert(key.into(), Value::String(resource));
        if values.is_empty() {
            self.0.remove(args);
        } else {
            self.0.insert(args.into(), json!(values));
        }
        self
    }

    /// Set the literal title.
    pub fn title(self, text: impl Into<String>) -> Self {
        self.literal(TITLE, text.into())
    }

    /// Set the literal subtitle.
    pub fn subtitle(self, text: impl Into<String>) -> Self {
        self.literal(SUBTITLE, text.into())
    }

    /// Set the literal body.
    pub fn body(self, text: impl Into<String>) -> Self {
        self.literal(BODY, text.into())
    }

    /// Resolve the title from the app's strings table.
    pub fn localized_title(self, key: impl Into<String>, args: &[&str]) -> Self {
        self.localized(TITLE, key.into(), args)
    }

    /// Resolve the subtitle from the app's strings table.
    pub fn localized_subtitle(self, key: impl Into<String>, args: &[&str]) -> Self {
        self.localized(SUBTITLE, key.into(), args)
    }

    /// Resolve the body from the app's strings table.
    pub fn localized_body(self, key: impl Into<String>, args: &[&str]) -> Self {
        self.localized(BODY, key.into(), args)
    }

    /// Select an alternate launch image.
    pub fn launch_image(mut self, name: impl Into<String>) -> Self {
        self.0
            .insert("launch-image".into(), Value::String(name.into()));
        self
    }

    /// Set a legacy localized action button label.
    pub fn action_loc_key(mut self, key: impl Into<String>) -> Self {
        self.0
            .insert("action-loc-key".into(), Value::String(key.into()));
        self
    }
}

/// An owned JSON notification body, independent of its recipient.
/// Use [Self::into_shared] before cloning a payload for multiple recipients.
///
/// ```
/// use apns_new::{InterruptionLevel, Payload};
///
/// let payload = Payload::alert("Delivery", "Your order has shipped")
///     .thread_id("order-42")
///     .interruption_level(InterruptionLevel::Active)
///     .custom("order_id", 42)?;
/// assert_eq!(payload.as_json()["order_id"], 42);
/// # Ok::<(), apns_new::PayloadError>(())
/// ```
#[derive(Clone, Deserialize)]
#[serde(try_from = "Value")]
#[must_use]
pub struct Payload(PayloadData);

#[derive(Clone)]
enum PayloadData {
    Owned(Value),
    Shared {
        data: Arc<(Value, Bytes)>,
        validated_kind: Option<PushType>,
    },
}

impl PartialEq for Payload {
    fn eq(&self, other: &Self) -> bool {
        self.as_json() == other.as_json()
    }
}

impl Serialize for Payload {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_newtype_struct("Payload", self.as_json())
    }
}

impl fmt::Debug for Payload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Payload").finish_non_exhaustive()
    }
}

impl Default for Payload {
    fn default() -> Self {
        Self::from_object(json!({"aps": {}}))
    }
}

impl TryFrom<Value> for Payload {
    type Error = PayloadError;

    fn try_from(value: Value) -> Result<Self, Self::Error> {
        Self::raw(value)
    }
}

impl From<Payload> for Value {
    fn from(payload: Payload) -> Self {
        payload.into_json()
    }
}

impl Payload {
    fn from_object(json: Value) -> Self {
        Self(PayloadData::Owned(json))
    }

    fn edit(self, change: impl FnOnce(&mut Value)) -> Self {
        let mut json = self.into_json();
        change(&mut json);
        Self::from_object(json)
    }

    /// Encode once and reuse successful validation for the inferred push type.
    /// Editing a clone discards its cached bytes and validation. Each send
    /// checks routing overrides, headers and the applicable byte limit.
    pub fn into_shared(self) -> Result<Self, Error> {
        if matches!(self.0, PayloadData::Shared { .. }) {
            return Ok(self);
        }
        let bytes = encode_body(self.as_json(), 5120)?;
        let kind = self.inferred_kind();
        // A caller may still select another push type before sending.
        let validated_kind = self.validate_for(kind).is_ok().then_some(kind);
        Ok(Self(PayloadData::Shared {
            data: Arc::new((self.into_json(), bytes)),
            validated_kind,
        }))
    }

    pub(crate) fn validated_kind(&self) -> Option<PushType> {
        match self.0 {
            PayloadData::Owned(_) => None,
            PayloadData::Shared { validated_kind, .. } => validated_kind,
        }
    }

    pub(crate) fn into_bytes(self, limit: usize) -> Result<Bytes, Error> {
        match self.0 {
            PayloadData::Owned(json) => encode_body(&json, limit),
            PayloadData::Shared { data, .. } => {
                check_size(data.1.len(), limit)?;
                Ok(data.1.clone())
            }
        }
    }

    /// Start with an empty `aps` dictionary, for example for a badge-only push.
    pub fn new() -> Self {
        Self::default()
    }

    /// Use a custom JSON object, preserving unknown fields. Checks dictionary
    /// shape only. Use the typed constructors to enforce field constraints.
    pub fn raw(value: Value) -> Result<Self, PayloadError> {
        if !value.is_object() || value.get("aps").is_some_and(|aps| !aps.is_object()) {
            return Err(PayloadError::InvalidDictionary);
        }
        Ok(Self::from_object(value))
    }

    /// Borrow the body as it will appear on the wire.
    #[must_use]
    pub fn as_json(&self) -> &Value {
        match &self.0 {
            PayloadData::Owned(json) => json,
            PayloadData::Shared { data, .. } => &data.0,
        }
    }

    /// Consume the builder without reserializing the JSON body.
    #[must_use]
    pub fn into_json(self) -> Value {
        match self.0 {
            PayloadData::Owned(json) => json,
            PayloadData::Shared { data, .. } => Arc::unwrap_or_clone(data).0,
        }
    }

    /// Set a title and body in a dictionary alert.
    pub fn alert(title: impl Into<String>, body: impl Into<String>) -> Self {
        Self::from_alert(Alert::new().title(title).body(body))
    }

    /// Construct a notification with a dictionary alert, including localization.
    pub fn from_alert(alert: Alert) -> Self {
        Self::new().field("alert", Value::Object(alert.0))
    }

    /// Construct a compact string alert for a body-only notification.
    pub fn body(body: impl Into<String>) -> Self {
        Self::new().field("alert", body.into())
    }

    /// Request a silent update. Use the background push type with priority 5.
    pub fn background() -> Self {
        Self::new().content_available()
    }

    /// Request a WidgetKit timeline refresh using the widgets push type.
    pub fn widgets() -> Self {
        Self::new().field("content-changed", true)
    }

    /// Notify a managed device using its PushMagic string. Send this body
    /// alone with the MDM push type, without adding any `aps` fields.
    pub fn mdm(push_magic: impl Into<String>) -> Self {
        Self::from_object(json!({"mdm": push_magic.into()}))
    }

    /// Construct a legacy Safari website push with URL format arguments.
    /// Pass an empty action to use Safari's default button label. Supply
    /// an empty slice if the website URL template has no placeholders.
    pub fn web(
        title: impl Into<String>,
        body: impl Into<String>,
        action: impl Into<String>,
        url_args: &[&str],
    ) -> Self {
        let mut payload = Self::alert(title, body);
        let action = action.into();
        if !action.is_empty() {
            payload = payload.edit(|json| json["aps"]["alert"]["action"] = Value::String(action));
        }
        payload.field("url-args", json!(url_args))
    }

    fn field(self, key: &str, value: impl Into<Value>) -> Self {
        self.edit(|json| json["aps"][key] = value.into())
    }

    /// Set the icon badge number. Zero removes the badge.
    pub fn badge(self, count: u32) -> Self {
        self.field("badge", count)
    }

    /// Set a sound name or [`Sound::critical`].
    pub fn sound(self, sound: impl Into<Sound>) -> Self {
        self.field("sound", sound.into().0)
    }

    /// Group notifications by conversation or thread.
    pub fn thread_id(self, id: impl Into<String>) -> Self {
        self.field("thread-id", id.into())
    }

    /// Select a registered notification action category.
    pub fn category(self, category: impl Into<String>) -> Self {
        self.field("category", category.into())
    }

    /// Identify the window to bring forward.
    pub fn target_content_id(self, id: impl Into<String>) -> Self {
        self.field("target-content-id", id.into())
    }

    /// Supply the Focus filter criteria for this notification.
    pub fn filter_criteria(self, criteria: impl Into<String>) -> Self {
        self.field("filter-criteria", criteria.into())
    }

    /// Ask the app to fetch content in the background.
    pub fn content_available(self) -> Self {
        self.field("content-available", 1)
    }

    /// Request processing by the notification service extension.
    pub fn mutable_content(self) -> Self {
        self.field("mutable-content", 1)
    }

    /// Set the notification's presentation level.
    pub fn interruption_level(self, level: InterruptionLevel) -> Self {
        self.field("interruption-level", json!(level))
    }

    /// Set a summary ranking from 0 to 1. For a wider ActivityKit range use
    /// [`LiveActivity::relevance_score`].
    pub fn relevance_score(self, score: f64) -> Result<Self, PayloadError> {
        if !(0.0..=1.0).contains(&score) {
            return Err(PayloadError::InvalidRelevance);
        }
        Ok(self.field("relevance-score", score))
    }

    /// Insert or replace application data alongside `aps`. Apple-defined
    /// top-level keys are reserved. Serialization errors are returned.
    pub fn custom(
        self,
        key: impl Into<String>,
        value: impl Serialize,
    ) -> Result<Self, PayloadError> {
        let key = key.into();
        if matches!(key.as_str(), "aps" | "mdm") {
            return Err(PayloadError::ReservedKey);
        }
        let value = serde_json::to_value(value)?;
        Ok(self.edit(|json| json[key] = value))
    }
}

fn check_size(actual: usize, limit: usize) -> Result<(), Error> {
    if actual > limit {
        return Err(Error::PayloadTooLarge { actual, limit });
    }
    Ok(())
}

// Keep counting after overflow so PayloadTooLarge reports the full wire size
// without allocating a second, potentially very large copy of the payload.
struct BodyWriter {
    bytes: Vec<u8>,
    actual: usize,
    limit: usize,
}

impl io::Write for BodyWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.actual = self.actual.saturating_add(buf.len());
        if self.actual <= self.limit {
            self.bytes.extend_from_slice(buf);
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn encode_body(json: &Value, limit: usize) -> Result<Bytes, Error> {
    let mut body = BodyWriter {
        bytes: Vec::with_capacity(128),
        actual: 0,
        limit,
    };
    serde_json::to_writer(&mut body, json)?;
    check_size(body.actual, limit)?;
    Ok(body.bytes.into())
}
