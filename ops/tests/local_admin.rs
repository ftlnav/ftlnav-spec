#![cfg(target_os = "linux")]

use ftlnav_ops::local_admin::{Frame, Snapshot, decode, encode, utc};
use serde_json::{Value, json};

const REQUEST: &[u8] = include_bytes!("../../fixtures/local-admin-v1/request.json");

#[test]
fn typed_examples_round_trip_without_extra_fields() {
    for data in [
        include_str!("../../fixtures/local-admin-v1/hub.json"),
        include_str!("../../fixtures/local-admin-v1/outpost.json"),
    ] {
        let frame: Value = serde_json::from_str(data).unwrap();
        let mut payload = frame["result"].clone();
        let snapshot: Snapshot = serde_json::from_value(payload.clone()).unwrap();
        assert_eq!(encode(snapshot).unwrap(), payload);
        payload["pairs"][0]["comparison_code"] = json!("forbidden");
        assert!(serde_json::from_value::<Snapshot>(payload).is_err());
    }
    assert_eq!(utc(0).as_deref(), Some("1970-01-01T00:00:00Z"));
    assert_eq!(utc(i64::MAX), None);
}

#[test]
fn only_the_snapshot_operation_is_versioned() {
    let original: Value = serde_json::from_slice(REQUEST).unwrap();
    for (key, value, code) in [
        ("operation", json!("revoke"), "invalid_request"),
        ("operation", json!("status"), "invalid_request"),
        ("version", json!(2), "not_supported"),
        ("limit", json!(0), "invalid_request"),
        ("limit", json!(101), "invalid_request"),
        ("offset", json!(-1), "invalid_request"),
        ("path", json!("/tmp"), "invalid_request"),
        ("command", json!({"operation":"revoke"}), "invalid_request"),
    ] {
        let mut row = original.clone();
        row[key] = value;
        assert_eq!(
            decode::<Value>(&serde_json::to_vec(&row).unwrap()).err(),
            Some(code)
        );
    }
    let duplicate =
        String::from_utf8(REQUEST.to_vec())
            .unwrap()
            .replacen('{', r#"{"operation":"revoke","#, 1);
    assert!(decode::<Value>(duplicate.as_bytes()).is_err());
    for duplicate in [
        br#"{"operation":"local_snapshot","operation":"status"}"#.as_slice(),
        br#"{"operation":"status","operation":"local_snapshot"}"#,
        br#"{"operation":"status","name":1,"name":2}"#,
    ] {
        assert_eq!(decode::<Value>(duplicate).err(), Some("invalid_request"));
    }
    assert!(matches!(
        decode::<Value>(br#"{"operation":"status"}"#),
        Ok(Frame::Legacy(_))
    ));
}

#[tokio::test(flavor = "current_thread")]
async fn idle_peer_cannot_keep_the_request_open() {
    let (mut server, _client) = tokio::net::UnixStream::pair().unwrap();
    let response = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        ftlnav_ops::local_admin::receive::<Value>(&mut server),
    )
    .await
    .expect("input deadline must be enforced by the receiver");
    assert_eq!(response.err(), Some("invalid_request"));
}

#[test]
fn validate_scope_and_page_each_collection() {
    let Frame::Read(mut request) = decode::<Value>(REQUEST).unwrap() else {
        panic!()
    };
    assert!(request.check("hub", &request.instance_id).is_ok());
    assert!(request.check("outpost", &request.instance_id).is_err());
    assert!(request.check("hub", "different").is_err());
    request.limit = 2;
    let mut next = None;
    assert_eq!(request.page(0..3, &mut next), [0, 1]);
    assert!(request.page(0..0, &mut next).is_empty());
    assert_eq!(next, Some(2));
    request.offset = next.take().unwrap();
    assert_eq!(request.page(0..3, &mut next), [2]);
    assert_eq!(next, None);
}
