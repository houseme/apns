//! Live Activity broadcasts and channel management.

use std::fmt;

use base64::{
    Engine,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
};
use bytes::Bytes;
use http::{HeaderValue, Request, StatusCode, header::CONTENT_TYPE};
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

use crate::{Client, Error, Payload, Priority, Response, client::Service};

/// Immutable delivery policy chosen when creating a Live Activity channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum StoragePolicy {
    /// Deliver only to devices online at send time. Expiration must be zero.
    None = 0,
    /// Store the latest broadcast for up to eight hours.
    MostRecent = 1,
}

fn bundle(id: &str) -> Result<&str, Error> {
    if id.split('.').any(|part| {
        part.is_empty() || !part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    }) {
        return Err(Error::Invalid("expected a bundle identifier"));
    }
    Ok(id)
}

pub(crate) fn valid_channel(id: &str) -> bool {
    !id.is_empty()
        && STANDARD
            .decode(id)
            .or_else(|_| STANDARD_NO_PAD.decode(id))
            .is_ok()
}

fn channel_header(id: &str) -> Result<HeaderValue, Error> {
    if !valid_channel(id) {
        return Err(Error::Invalid("expected a base64 channel ID"));
    }
    let mut header =
        HeaderValue::from_str(id).map_err(|_| Error::Invalid("invalid channel header"))?;
    header.set_sensitive(true);
    Ok(header)
}

/// An update or end event for devices subscribed to a Live Activity channel.
///
/// Use the app bundle ID without the per-device Live Activity topic suffix.
/// A channel belongs to one environment. Start activities individually, using
/// [`crate::LiveActivity::input_push_channel`] to subscribe on start.
///
/// ```no_run
/// use apns_new::{Broadcast, Client, LiveActivity, Priority, StoragePolicy};
/// use serde_json::json;
///
/// # async fn send(client: &Client) -> Result<(), Box<dyn std::error::Error>> {
/// let app = "org.example.scores";
/// let id = client.create_channel(app, StoragePolicy::None).await?;
/// // Store the ID and share it with subscribers before publishing updates.
/// let update = LiveActivity::update(1_800_000_000, json!({"score": 3}))?;
/// client.broadcast(Broadcast::new(app, &id, update).priority(Priority::Normal)).await?;
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
#[must_use]
pub struct Broadcast {
    bundle_id: String,
    channel_id: String,
    payload: Payload,
    priority: Priority,
    expiration: u64,
    request_id: Option<Uuid>,
}

impl fmt::Debug for Broadcast {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Broadcast")
            .field("request_id", &self.request_id)
            .field("expiration", &self.expiration)
            .finish_non_exhaustive()
    }
}

impl Broadcast {
    /// Prepare an immediate broadcast with no storage. Validation runs before sending.
    pub fn new(
        bundle_id: impl Into<String>,
        channel_id: impl Into<String>,
        payload: impl Into<Payload>,
    ) -> Self {
        Self {
            bundle_id: bundle_id.into(),
            channel_id: channel_id.into(),
            payload: payload.into(),
            priority: Priority::High,
            expiration: 0,
            request_id: None,
        }
    }

    /// Choose immediate or power-aware delivery. ActivityKit requires priority 10 or 5.
    pub fn priority(mut self, priority: Priority) -> Self {
        self.priority = priority;
        self
    }

    /// Set expiry in Unix seconds. Nonzero values require [`StoragePolicy::MostRecent`].
    pub fn expiration(mut self, timestamp: u64) -> Self {
        self.expiration = timestamp;
        self
    }

    /// Choose the request UUID. By default APNs generates it.
    pub fn request_id(mut self, id: Uuid) -> Self {
        self.request_id = Some(id);
        self
    }

    fn into_request(self) -> Result<Request<Bytes>, Error> {
        self.payload.validate_activity()?;
        if self.payload.as_json()["aps"]["event"] == "start" || self.priority == Priority::Low {
            return Err(Error::Invalid(
                "broadcasts require an update or end event and priority 5 or 10",
            ));
        }
        let mut request = Request::post(format!("/4/broadcasts/apps/{}", bundle(&self.bundle_id)?))
            .header(CONTENT_TYPE, "application/json")
            .header("apns-channel-id", channel_header(&self.channel_id)?)
            .header("apns-push-type", "liveactivity")
            .header("apns-priority", self.priority.to_string())
            .header("apns-expiration", self.expiration);
        if let Some(id) = self.request_id {
            request = request.header("apns-request-id", id.to_string());
        }
        let body = serde_json::to_vec(&self.payload)?;
        if body.len() > 5120 {
            return Err(Error::PayloadTooLarge {
                actual: body.len(),
                limit: 5120,
            });
        }
        Ok(request.body(body.into())?)
    }
}

fn channel_path(bundle_id: &str) -> Result<String, Error> {
    Ok(format!("/1/apps/{}/channels", bundle(bundle_id)?))
}

fn read_policy(body: &[u8]) -> Result<StoragePolicy, Error> {
    #[derive(Deserialize)]
    #[serde(rename_all = "kebab-case")]
    struct Config {
        push_type: String,
        message_storage_policy: u8,
    }
    if !body.trim_ascii_start().starts_with(b"{") {
        return Err(Error::Protocol("expected a channel configuration object"));
    }
    let config: Config = serde_json::from_slice(body)
        .map_err(|_| Error::Protocol("malformed channel configuration"))?;
    if !config.push_type.eq_ignore_ascii_case("LiveActivity") {
        return Err(Error::Protocol("unsupported channel push type"));
    }
    match config.message_storage_policy {
        0 => Ok(StoragePolicy::None),
        1 => Ok(StoragePolicy::MostRecent),
        _ => Err(Error::Protocol("unknown message storage policy")),
    }
}

impl Client {
    /// Broadcast to a Live Activity channel. Requires Apple's broadcast capability.
    pub async fn broadcast(&self, message: Broadcast) -> Result<Response, Error> {
        let reply = self
            .execute(Service::Broadcast, message.into_request()?, StatusCode::OK)
            .await?;
        Ok(Response::from_parts(
            reply.status(),
            reply.headers(),
            reply.body(),
        ))
    }

    /// Create a Live Activity channel and return its base64 ID. Persist it for
    /// subsequent updates and delete the channel when no longer needed.
    pub async fn create_channel(
        &self,
        bundle_id: &str,
        policy: StoragePolicy,
    ) -> Result<String, Error> {
        let config = json!({"message-storage-policy": policy as u8, "push-type": "LiveActivity"});
        let request = Request::post(channel_path(bundle_id)?)
            .header(CONTENT_TYPE, "application/json")
            .body(serde_json::to_vec(&config)?.into())?;
        let reply = self
            .execute(Service::Channels, request, StatusCode::CREATED)
            .await?;
        reply
            .headers()
            .get("apns-channel-id")
            .and_then(|v| v.to_str().ok())
            .filter(|id| valid_channel(id))
            .map(str::to_owned)
            .ok_or(Error::Protocol("missing or invalid apns-channel-id"))
    }

    /// Read a Live Activity channel's storage policy.
    pub async fn read_channel(
        &self,
        bundle_id: &str,
        channel_id: &str,
    ) -> Result<StoragePolicy, Error> {
        let request = Request::get(channel_path(bundle_id)?)
            .header("apns-channel-id", channel_header(channel_id)?)
            .body(Bytes::new())?;
        let reply = self
            .execute(Service::Channels, request, StatusCode::OK)
            .await?;
        read_policy(reply.body())
    }

    /// List channel IDs for this app in the client's environment.
    pub async fn list_channels(&self, bundle_id: &str) -> Result<Vec<String>, Error> {
        #[derive(Deserialize)]
        struct List {
            channels: Vec<String>,
        }
        let request = Request::get(format!("/1/apps/{}/all-channels", bundle(bundle_id)?))
            .body(Bytes::new())?;
        let reply = self
            .execute(Service::Channels, request, StatusCode::OK)
            .await?;
        if !reply.body().trim_ascii_start().starts_with(b"{") {
            return Err(Error::Protocol("expected a channel list object"));
        }
        let list: List = serde_json::from_slice(reply.body())
            .map_err(|_| Error::Protocol("malformed channel list"))?;
        if !list.channels.iter().all(|id| valid_channel(id)) {
            return Err(Error::Protocol("invalid channel ID in list"));
        }
        Ok(list.channels)
    }

    /// Permanently delete the channel. APNs may still deliver stored messages.
    pub async fn delete_channel(&self, bundle_id: &str, channel_id: &str) -> Result<(), Error> {
        let request = Request::delete(channel_path(bundle_id)?)
            .header("apns-channel-id", channel_header(channel_id)?)
            .body(Bytes::new())?;
        self.execute(Service::Channels, request, StatusCode::NO_CONTENT)
            .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::LiveActivity;

    const ID: &str = "dGVzdA==";
    const APP: &str = "org.example.App-2";

    #[test]
    fn broadcast_uses_channel_headers_and_hides_content() {
        let update = LiveActivity::update(42, json!({"note":"private"})).unwrap();
        let message = Broadcast::new(APP, ID, update);
        let debug = format!("{message:?}");
        assert!(!debug.contains(ID) && !debug.contains("private"));
        let request = message.clone().into_request().unwrap();
        assert_eq!(request.uri(), "/4/broadcasts/apps/org.example.App-2");
        assert_eq!(request.headers()["apns-priority"], "10");
        assert_eq!(request.headers()["apns-expiration"], "0");
        assert_eq!(request.headers()["apns-push-type"], "liveactivity");
        assert_eq!(request.headers()["apns-channel-id"], ID);
        assert!(request.headers()["apns-channel-id"].is_sensitive());
        assert!(!request.headers().contains_key("apns-topic"));
        assert!(!request.headers().contains_key("apns-request-id"));
        assert!(
            message
                .clone()
                .priority(Priority::Low)
                .into_request()
                .is_err()
        );
        let request = message
            .expiration(73)
            .priority(Priority::Normal)
            .request_id(Uuid::nil())
            .into_request()
            .unwrap();
        assert_eq!(request.headers()["apns-priority"], "5");
        assert_eq!(request.headers()["apns-expiration"], "73");
        assert_eq!(
            request.headers()["apns-request-id"],
            Uuid::nil().to_string()
        );
    }

    #[test]
    fn validates_app_id_channel_and_event() {
        for id in ["", ".", "a..b", "a/../b", "a?b", "a%2fb"] {
            assert!(channel_path(id).is_err());
        }
        for id in ["", "\r\n", "bad id", "++===", "a"] {
            assert!(channel_header(id).is_err());
        }
        for event in ["start", "other"] {
            let payload =
                Payload::raw(json!({"aps":{"event":event,"timestamp":42,"content-state":{}}}))
                    .unwrap();
            assert!(matches!(
                Broadcast::new(APP, ID, payload).into_request(),
                Err(Error::Invalid(_))
            ));
        }
        assert!(
            Broadcast::new(APP, ID, Payload::background())
                .into_request()
                .is_err()
        );
    }

    #[test]
    fn broadcast_limit_uses_encoded_bytes() {
        let message = |n| {
            Broadcast::new(
                APP,
                ID,
                LiveActivity::end(42, json!({"name": "é".repeat(10) + &"x".repeat(n)})).unwrap(),
            )
        };
        let padding = 5120 - message(0).into_request().unwrap().body().len();
        assert_eq!(message(padding).into_request().unwrap().body().len(), 5120);
        assert!(matches!(
            message(padding + 1).into_request(),
            Err(Error::PayloadTooLarge {
                actual: 5121,
                limit: 5120
            })
        ));
    }

    #[test]
    fn reads_only_supported_channel_settings() {
        let policy = |kind, value| {
            read_policy(
                &serde_json::to_vec(&json!({"push-type":kind,"message-storage-policy":value}))
                    .unwrap(),
            )
        };
        assert_eq!(policy("LiveActivity", 0).unwrap(), StoragePolicy::None);
        assert_eq!(
            policy("LiveActivity", 1).unwrap(),
            StoragePolicy::MostRecent
        );
        assert!(policy("LiveActivity", 2).is_err());
        assert!(policy("unknown", 1).is_err());
        assert!(read_policy(br#"["LiveActivity",1]"#).is_err());
        assert!(matches!(read_policy(b"{}"), Err(Error::Protocol(_))));
    }
}
