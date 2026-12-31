use super::*;

#[test]
fn alert_flags_and_custom_data_have_exact_wire_types() {
    #[derive(Serialize)]
    struct Order {
        id: u64,
        placed: bool,
    }

    let payload = Payload::alert("Your order", "On its way")
        .badge(0)
        .thread_id("order-1")
        .category("TRACK")
        .sound("default")
        .target_content_id("order")
        .filter_criteria("orders")
        .mutable_content()
        .content_available()
        .interruption_level(InterruptionLevel::TimeSensitive)
        .relevance_score(0.75)
        .unwrap()
        .custom(
            "order",
            Order {
                id: 1,
                placed: true,
            },
        )
        .unwrap();
    assert_eq!(
        payload.into_json(),
        json!({
            "aps": {
                "alert": {"title":"Your order", "body":"On its way"},
                "badge":0, "thread-id":"order-1", "category":"TRACK", "sound":"default",
                "target-content-id":"order", "filter-criteria":"orders",
                "mutable-content":1, "content-available":1,
                "interruption-level":"time-sensitive", "relevance-score":0.75
            },
            "order": {"id":1, "placed":true}
        })
    );
}

#[test]
fn localization_replaces_literals_and_stale_arguments() {
    let alert = Alert::new()
        .title("Draft")
        .localized_title("TITLE", &["Ada"])
        .localized_subtitle("DRAFT", &["old"])
        .localized_subtitle("SUB", &[])
        .localized_body("MSG", &["Alex", "B"])
        .launch_image("message")
        .action_loc_key("REPLY");
    assert_eq!(
        Payload::from_alert(alert.clone()).as_json()["aps"]["alert"],
        json!({
            "title-loc-key":"TITLE", "title-loc-args":["Ada"], "subtitle-loc-key":"SUB",
            "loc-key":"MSG", "loc-args":["Alex", "B"], "launch-image":"message", "action-loc-key":"REPLY"
        })
    );
    let plain = alert.title("Alice").subtitle("Now").body("Hello");
    assert_eq!(
        serde_json::to_value(plain).unwrap(),
        json!({
            "title":"Alice", "subtitle":"Now", "body":"Hello", "launch-image":"message", "action-loc-key":"REPLY"
        })
    );
}

#[test]
fn compact_safari_background_widget_and_mdm_shapes() {
    assert_eq!(
        Payload::body("Hi").into_json(),
        json!({"aps":{"alert":"Hi"}})
    );
    assert_eq!(
        Payload::web("Mail", "Read", "Open", &["42"]).into_json(),
        json!({
            "aps": {"alert":{"title":"Mail","body":"Read","action":"Open"},"url-args":["42"]}
        })
    );
    assert_eq!(
        Payload::background().into_json(),
        json!({"aps":{"content-available":1}})
    );
    assert_eq!(
        Payload::widgets().into_json(),
        json!({"aps":{"content-changed":true}})
    );
    assert_eq!(Payload::mdm("magic").into_json(), json!({"mdm":"magic"}));
}

#[test]
fn critical_sound_and_relevance_boundaries() {
    for level in [0.0, 1.0] {
        let payload = Payload::new()
            .sound(Sound::critical("ring.aiff", level).unwrap())
            .relevance_score(level)
            .unwrap();
        assert_eq!(
            payload.as_json()["aps"]["sound"],
            json!({"critical":1, "name":"ring.aiff", "volume":level})
        );
    }
    let omitted = Sound::critical("default", None).unwrap();
    assert_eq!(
        serde_json::to_value(omitted).unwrap(),
        json!({"critical":1, "name":"default"})
    );
    for level in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -0.01, 1.01] {
        assert!(matches!(
            Sound::critical("default", level),
            Err(PayloadError::InvalidVolume)
        ));
        assert!(matches!(
            Payload::new().relevance_score(level),
            Err(PayloadError::InvalidRelevance)
        ));
    }
}

#[test]
fn reserved_fields_and_serialization_failures_are_rejected() {
    for key in ["aps", "mdm"] {
        assert!(matches!(
            Payload::new().custom(key, false),
            Err(PayloadError::ReservedKey)
        ));
    }
    let invalid_keys = std::collections::BTreeMap::from([((1, 2), 42)]);
    assert!(matches!(
        Payload::new().custom("data", invalid_keys),
        Err(PayloadError::Serialization(_))
    ));
}

#[test]
fn raw_deserialization_preserves_unknown_fields_and_enforces_shape() {
    let raw = json!({"aps":{"future-flag":1},"unknown":{"id":7}});
    let payload: Payload = serde_json::from_value(raw.clone()).unwrap();
    assert_eq!(serde_json::to_value(&payload).unwrap(), raw);
    assert_eq!(payload.badge(1).as_json()["aps"]["future-flag"], 1);
    for invalid in [
        json!(null),
        json!("foo"),
        json!([]),
        json!({"aps":1}),
        json!({"aps":null}),
    ] {
        assert!(Payload::raw(invalid.clone()).is_err());
        assert!(serde_json::from_value::<Payload>(invalid).is_err());
    }
}

#[test]
fn payload_debug_output_omits_content() {
    let alert = Alert::new().title("Private");
    let payload = Payload::from_alert(alert.clone())
        .custom("data", "Private")
        .unwrap();
    let mdm = Payload::mdm("Private");
    assert!(!format!("{alert:?} {payload:?} {mdm:?}").contains("Private"));
}

fn start() -> LiveActivity {
    LiveActivity::start(
        15,
        json!({"minutes": 12}),
        "Route",
        json!({"line":"A"}),
        Alert::new()
            .localized_title("ROUTE", &["A"])
            .localized_body("BOARD", &[]),
    )
    .unwrap()
}

#[test]
fn activity_start_uses_nested_alert_and_exclusive_update_destination() {
    let activity = start()
        .alert_sound("default")
        .unwrap()
        .input_push_channel("YQ==")
        .unwrap();
    assert_eq!(
        activity.clone().into_payload().into_json(),
        json!({
            "aps":{
                "event":"start", "timestamp":15, "content-state":{"minutes":12},
                "attributes-type":"Route","attributes":{"line":"A"},
                "alert":{"title":{"loc-key":"ROUTE","loc-args":["A"]},"body":{"loc-key":"BOARD"},"sound":"default"},
                "input-push-channel":"YQ=="
            }
        })
    );
    assert!(activity.input_push_token().is_err());
    let token = start().input_push_token().unwrap();
    assert_eq!(
        serde_json::to_value(&token).unwrap()["aps"]["input-push-token"],
        1
    );
    assert!(token.input_push_channel("YQ==").is_err());
    assert!(start().input_push_channel(" ").is_err());
    assert!(start().dismissal_date(0).is_err());
}

#[test]
fn activity_update_and_end_encode_dates_and_support_extended_ranking() {
    let update = LiveActivity::update(17, json!({"minutes":10}))
        .unwrap()
        .stale_date(30)
        .relevance_score(100.0)
        .unwrap();
    assert_eq!(
        update.clone().into_payload().into_json(),
        json!({
            "aps":{"timestamp":17,"event":"update","content-state":{"minutes":10},"stale-date":30,"relevance-score":100.0}
        })
    );
    assert!(update.clone().alert_sound("default").is_err());
    assert!(update.clone().input_push_token().is_err());
    assert!(update.clone().input_push_channel("YQ==").is_err());
    assert!(update.relevance_score(f64::NAN).is_err());
    let end = LiveActivity::end(45, json!({"minutes":0}))
        .unwrap()
        .dismissal_date(46)
        .unwrap();
    assert_eq!(
        end.into_payload().into_json(),
        json!({
            "aps":{"timestamp":45,"event":"end","content-state":{"minutes":0},"dismissal-date":46}
        })
    );
}

#[test]
fn activity_rejects_wrong_dictionary_shapes_and_missing_start_fields() {
    assert!(LiveActivity::update(1, 5).is_err());
    assert!(LiveActivity::end(1, json!([])).is_err());
    let alert = Alert::new().title("Trip");
    assert!(LiveActivity::start(1, json!({}), "Route", false, alert.clone()).is_err());
    assert!(LiveActivity::start(1, json!({}), " ", json!({}), alert).is_err());
    assert!(LiveActivity::start(1, json!({}), "Route", json!({}), Alert::new()).is_err());
}

#[test]
fn activity_alert_checks_nested_localization_arguments_and_sound() {
    let mut raw = start().into_payload().into_json();
    let alert = &mut raw["aps"]["alert"];
    alert["title"]["loc-args"] = json!([]);
    alert["body"]["loc-args"] = json!(["Line A", "42"]);
    alert["sound"] = json!("default");
    raw["aps"]["content-state"]["loc-args"] = json!([42]);
    assert!(
        Payload::raw(raw.clone())
            .unwrap()
            .validate_activity()
            .is_ok()
    );

    for args in [
        json!("A"),
        json!([false]),
        json!(["A", null]),
        json!([{"key":"A"}]),
    ] {
        let mut invalid = raw.clone();
        invalid["aps"]["alert"]["body"]["loc-args"] = args;
        assert!(Payload::raw(invalid).unwrap().validate_activity().is_err());
    }
    raw["aps"]["alert"]["sound"] = json!(false);
    assert!(Payload::raw(raw).unwrap().validate_activity().is_err());
}

#[test]
fn safari_omits_empty_action_but_preserves_empty_url_arguments() {
    assert_eq!(
        Payload::web("News", "Update", "", &[]).into_json(),
        json!({"aps":{"alert":{"title":"News","body":"Update"},"url-args":[]}})
    );
}

#[test]
fn oversized_writes_stop_growing_the_buffer_but_keep_counting() {
    use std::io::Write;

    let mut writer = BodyWriter {
        bytes: Vec::new(),
        actual: 0,
        limit: 4096,
    };
    writer.write_all(&[0; 4096]).unwrap();
    assert_eq!(writer.bytes.len(), 4096);
    let capacity = writer.bytes.capacity();
    for _ in 0..256 {
        writer.write_all(&[0; 4096]).unwrap();
    }
    assert_eq!(writer.actual, 257 * 4096);
    assert_eq!(writer.bytes.len(), 4096);
    assert_eq!(writer.bytes.capacity(), capacity);
}

#[test]
fn fanout_reuses_encoded_bytes_and_isolates_edits() {
    let payload = Payload::body("hello")
        .custom("id", 1)
        .unwrap()
        .into_shared()
        .unwrap();
    assert!(Payload::body("x".repeat(5120)).into_shared().is_err());
    let original = payload.clone().into_bytes(4096).unwrap();
    let copy: Payload = serde_json::from_slice(&original).unwrap();
    assert_eq!(payload, copy);
    assert_eq!(serde_json::to_vec(&payload).unwrap(), original);
    let edited = payload.clone().badge(3).custom("id", 2).unwrap();
    assert_eq!(
        payload.clone().into_bytes(4096).unwrap().as_ptr(),
        original.as_ptr()
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&edited.into_bytes(4096).unwrap()).unwrap(),
        json!({"aps":{"alert":"hello","badge":3},"id":2})
    );

    // Mutation must invalidate the cache even after the last other owner drops.
    let changed = payload.badge(0).into_bytes(4096).unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&changed).unwrap(),
        json!({"aps":{"alert":"hello","badge":0},"id":1})
    );
}

#[test]
fn concurrent_fanout_shares_one_body_and_preserves_route_limits() {
    use crate::{Error, Notification, PushType};
    let payload = Payload::body("x".repeat(4200)).into_shared().unwrap();
    let start = std::sync::Barrier::new(8);
    let bodies = std::thread::scope(|scope| {
        let workers: Vec<_> = (0..8)
            .map(|_| {
                scope.spawn(|| {
                    start.wait();
                    Notification::new("00", "org.example", payload.clone())
                        .push_type(PushType::Voip)
                        .into_request()
                        .unwrap()
                        .into_body()
                })
            })
            .collect();
        workers
            .into_iter()
            .map(|w| w.join().unwrap())
            .collect::<Vec<_>>()
    });
    assert!(bodies.iter().all(|b| b.as_ptr() == bodies[0].as_ptr()));
    assert!(
        matches!(Notification::new("01","org.example",payload).into_request(),
        Err(Error::PayloadTooLarge{actual,limit:4096}) if actual==bodies[0].len())
    );
}
