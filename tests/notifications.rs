//! Device routing, size limits, and per-device handling without APNs credentials.

use std::num::NonZeroUsize;

use apns_new::{
    Alert, Client, Environment, Error, ErrorReason, LiveActivity, Notification, Payload, Priority,
    PushType, Uuid,
};
use bytes::Bytes;
use http::{Response, StatusCode};
use serde_json::json;

const APP: &str = "org.example.app";

fn push(payload: impl Into<Payload>) -> Notification {
    Notification::new("00AF", APP, payload)
}

#[test]
fn infers_routing_and_does_not_duplicate_topic_suffixes() {
    let cases = [
        (Payload::web("News", "Read", "Open", &["item"]), "alert", ""),
        (Payload::background(), "background", ""),
        (Payload::new().badge(0).content_available(), "alert", ""),
        (Payload::widgets(), "widgets", ".push-type.widgets"),
        (Payload::mdm("push-magic"), "mdm", ""),
        (
            LiveActivity::update(100, json!({"x":1}))
                .unwrap()
                .into_payload(),
            "liveactivity",
            ".push-type.liveactivity",
        ),
    ];
    for (payload, kind, suffix) in cases {
        let topic = format!("{APP}{suffix}");
        for input in [APP, topic.as_str()] {
            let req = Notification::new("0f", input, payload.clone())
                .into_request()
                .unwrap();
            assert_eq!(req.headers()["apns-topic"], topic);
            assert_eq!(req.headers()["apns-push-type"], kind);
            assert_eq!(req.uri(), "/3/device/0f");
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(req.body()).unwrap(),
                *payload.as_json()
            );
        }
    }
}

#[test]
fn explicit_push_types_use_apple_header_values() {
    for (kind, name, suffix) in [
        (PushType::Accessory, "accessory", ".push-type.accessory"),
        (PushType::Location, "location", ".location-query"),
        (PushType::Voip, "voip", ".voip"),
        (PushType::PushToTalk, "pushtotalk", ".voip-ptt"),
        (PushType::Complication, "complication", ""),
        (
            PushType::FileProvider,
            "fileprovider",
            ".pushkit.fileprovider",
        ),
        (PushType::Controls, "controls", ".push-type.controls"),
    ] {
        let payload = if kind == PushType::Controls {
            Payload::widgets()
        } else {
            Payload::new()
        };
        let req = push(payload).push_type(kind).into_request().unwrap();
        assert_eq!(req.headers()["apns-push-type"], name);
        assert_eq!(req.headers()["apns-topic"], format!("{APP}{suffix}"));
    }
}

#[test]
fn validates_device_topic_and_visible_content() {
    for token in ["", "abc", "ff/aa", "GG", "cd?a", "cd\r\n"] {
        assert!(
            Notification::new(token, APP, Payload::body("hi"))
                .into_request()
                .is_err()
        );
    }
    for topic in ["", "a\nb", "a b"] {
        assert!(
            Notification::new("ff", topic, Payload::body("hi"))
                .into_request()
                .is_err()
        );
    }
    for invalid in [
        push(Payload::new()),
        push(Payload::background()).priority(Priority::High),
        push(Payload::background()).priority(Priority::Low),
        push(Payload::body("hi").content_available()).push_type(PushType::Background),
        push(Payload::body("hi")).push_type(PushType::Widgets),
        push(Payload::background()).push_type(PushType::Controls),
        push(Payload::mdm("")).push_type(PushType::Mdm),
        push(Payload::mdm("magic").badge(1)),
        push(Payload::mdm("magic")).push_type(PushType::Voip),
    ] {
        assert!(matches!(invalid.into_request(), Err(Error::Invalid(_))));
    }
}

#[test]
fn enforces_encoded_length_including_utf8_and_json_escaping() {
    for (kind, limit) in [(PushType::Alert, 4096), (PushType::Voip, 5120)] {
        let request = |n| {
            push(Payload::body(format!("🎯\n\"{}", "x".repeat(n))))
                .push_type(kind)
                .into_request()
        };
        let padding = limit - request(0).unwrap().body().len();
        assert_eq!(request(padding).unwrap().body().len(), limit);
        assert!(
            matches!(request(padding + 1), Err(Error::PayloadTooLarge { actual, limit: cap }) if actual == limit+1 && cap==limit)
        );
    }
}

#[test]
fn headers_are_separate_from_payload_and_debug_is_redacted() {
    let push = Notification::new("deadbeef", APP, Payload::body("secret"));
    let debug = format!("{push:?}");
    assert!(!debug.contains("deadbeef") && !debug.contains("secret"));
    let basic = push.clone().into_request().unwrap();
    for header in [
        "apns-id",
        "apns-expiration",
        "apns-priority",
        "apns-collapse-id",
    ] {
        assert!(!basic.headers().contains_key(header));
    }
    for invalid in ["x".repeat(65), "✨".repeat(22), "\n".into(), String::new()] {
        assert!(push.clone().collapse_id(invalid).into_request().is_err());
    }
    let request = push
        .id(Uuid::nil())
        .expiration(0)
        .priority(Priority::Low)
        .collapse_id("é".repeat(32))
        .into_request()
        .unwrap();
    assert_eq!(request.headers()["apns-priority"], "1");
    assert_eq!(request.headers()["apns-id"], Uuid::nil().to_string());
    assert_eq!(request.headers()["apns-expiration"], "0");
    assert_eq!(request.headers()["apns-collapse-id"].as_bytes().len(), 64);
    assert_eq!(basic.body(), request.body());
}

#[test]
fn checks_deserialized_activities_before_sending() {
    let start = LiveActivity::start(
        10,
        json!({}),
        "Route",
        json!({}),
        Alert::new().title("Depart"),
    )
    .unwrap();
    assert!(push(start.clone()).into_request().is_ok());
    assert!(start.clone().input_push_channel("bad id").is_err());
    let mut raw = start.into_payload().into_json();
    for field in [
        "attributes-type",
        "attributes",
        "alert",
        "timestamp",
        "content-state",
    ] {
        let mut incomplete = raw.clone();
        incomplete["aps"].as_object_mut().unwrap().remove(field);
        assert!(
            push(Payload::raw(incomplete).unwrap())
                .into_request()
                .is_err()
        );
    }
    raw["aps"]["input-push-token"] = json!(1);
    raw["aps"]["input-push-channel"] = json!("YQ==");
    assert!(push(Payload::raw(raw).unwrap()).into_request().is_err());
}

#[tokio::test]
async fn batch_isolates_local_failures_and_does_not_follow_redirects() {
    let client = Client::mock(Environment::Sandbox, |req| {
        assert_eq!(req.uri().host(), Some("api.sandbox.push.apple.com"));
        assert!(!req.headers().contains_key("authorization"));
        match req.uri().path() {
            "/3/device/00AF" => Response::new(Bytes::new()),
            "/3/device/01" => Response::builder()
                .status(410)
                .body(Bytes::from_static(
                    br#"{"reason":"Unregistered","timestamp":150}"#,
                ))
                .unwrap(),
            "/3/device/02" => Response::builder()
                .status(307)
                .header("location", "https://example.invalid/")
                .body(Bytes::new())
                .unwrap(),
            _ => panic!("unexpected request"),
        }
    });
    let jobs =
        ["00AF", "invalid", "01", "02"].map(|id| Notification::new(id, APP, Payload::background()));
    let results = client.send_batch(jobs, NonZeroUsize::new(2).unwrap()).await;
    assert!(matches!(&results[..], [
        Ok(_), Err(Error::Invalid(_)), Err(Error::Rejected(dead)), Err(Error::Rejected(redirect))
    ] if dead.reason == Some(ErrorReason::Unregistered) && dead.should_disable(149)
        && !dead.should_disable(151) && redirect.status == StatusCode::TEMPORARY_REDIRECT));
}

#[tokio::test]
async fn channel_responses_require_named_fields_and_the_management_origin() {
    for (env, authority) in [
        (
            Environment::Sandbox,
            "api-manage-broadcast.sandbox.push.apple.com:2195",
        ),
        (
            Environment::Production,
            "api-manage-broadcast.push.apple.com:2196",
        ),
    ] {
        let client = Client::mock(env, move |req| {
            assert_eq!(req.uri().authority().unwrap(), authority);
            Response::new(Bytes::from_static(br#"[["YQ=="]]"#))
        });
        assert!(matches!(
            client.list_channels(APP).await,
            Err(Error::Protocol(_))
        ));
    }
}

#[test]
fn silent_pushes_keep_application_data_outside_aps() {
    let request = push(Payload::background().custom("sync", "inbox").unwrap())
        .into_request()
        .unwrap();
    assert_eq!(request.headers()["apns-priority"], "5");
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(request.body()).unwrap(),
        json!({"aps":{"content-available":1},"sync":"inbox"})
    );
    for payload in [
        Payload::background().mutable_content(),
        Payload::background().category("OPEN"),
        Payload::raw(json!({"aps":{"content-available":1,"sound":null}})).unwrap(),
    ] {
        assert!(push(payload).into_request().is_err());
    }
}

#[test]
fn push_type_overrides_cannot_bypass_specialized_payload_validation() {
    let activity = LiveActivity::update(123, json!({"score":1})).unwrap();
    assert!(
        push(activity)
            .push_type(PushType::Voip)
            .into_request()
            .is_err()
    );
    assert!(
        push(Payload::widgets())
            .push_type(PushType::Location)
            .into_request()
            .is_err()
    );
    assert!(
        push(Payload::widgets().content_available())
            .into_request()
            .is_err()
    );
}

#[test]
fn rejects_invalid_raw_alert_fields_without_discarding_future_keys() {
    for aps in [
        json!({"alert":42}),
        json!({"alert":{}}),
        json!({"badge":"3"}),
        json!({"sound":false}),
        json!({"sound":{"critical":1,"name":"default","volume":2}}),
        json!({"alert":"Hi","content-available":true}),
        json!({"alert":"Hi","mutable-content":true}),
        json!({"alert":"Hi","relevance-score":2.0}),
    ] {
        assert!(
            push(Payload::raw(json!({"aps":aps})).unwrap())
                .into_request()
                .is_err(),
            "{aps}"
        );
    }
    let future = json!({"aps":{"alert":"Hi","future-key":true}});
    let req = push(Payload::raw(future.clone()).unwrap())
        .into_request()
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(req.body()).unwrap(),
        future
    );
}

#[test]
fn validates_activity_alert_and_optional_fields_after_deserialization() {
    let activity = LiveActivity::start(
        2,
        json!({}),
        "Trip",
        json!({}),
        Alert::new().localized_title("TRIP", &["A"]),
    )
    .unwrap();
    let start = activity.into_payload().into_json();
    assert!(
        push(Payload::raw(start.clone()).unwrap())
            .into_request()
            .is_ok()
    );
    for (key, value) in [
        ("alert", json!({"title":null})),
        ("alert", json!({"body":{"loc-key":42}})),
        ("stale-date", json!("later")),
        ("relevance-score", json!(true)),
    ] {
        let mut raw = start.clone();
        raw["aps"][key] = value;
        assert!(
            push(Payload::raw(raw).unwrap()).into_request().is_err(),
            "{key}"
        );
    }
    let mut end = LiveActivity::end(12, json!({}))
        .unwrap()
        .into_payload()
        .into_json();
    end["aps"]["dismissal-date"] = json!("tomorrow");
    assert!(push(Payload::raw(end).unwrap()).into_request().is_err());
}

#[tokio::test]
async fn broadcasts_reject_mixed_envelopes_before_transport() {
    let client = Client::mock(Environment::Production, |_| {
        panic!("unexpected network request")
    });
    let mut mixed = LiveActivity::update(42, json!({}))
        .unwrap()
        .into_payload()
        .into_json();
    mixed["mdm"] = json!("magic");
    let message = apns_new::Broadcast::new(APP, "YQ==", Payload::raw(mixed).unwrap());
    assert!(matches!(
        client.broadcast(message).await,
        Err(Error::Invalid(_))
    ));
}
