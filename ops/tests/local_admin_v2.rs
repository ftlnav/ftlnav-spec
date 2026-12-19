#![cfg(target_os = "linux")]

use ftlnav_ops::local_admin::{Frame, decode};
use ftlnav_ops::local_admin_v2::{
    Action, CapabilitiesResult, CommitOutcome, CommitParams, CommitReady, DeliveryParams,
    ErrorCode, Method, OperationCoordinator, OperationState, PlanImpact, PlanParams, Product,
    Request, ResponseEnvelope, decode_request, sanitize_message,
};
use serde_json::{Value, json};
use tempfile::tempdir;

#[test]
fn fixtures_round_trip_strictly() {
    let req_bytes = include_bytes!("../../fixtures/local-admin-v2/capabilities-request.json");
    let Frame::V2(req) = decode::<Value>(req_bytes).unwrap() else {
        panic!("expected v2 frame");
    };
    assert_eq!(req.method, Method::Capabilities);
    assert_eq!(req.product, Product::Hub);

    let cap_resp: ResponseEnvelope = serde_json::from_str(include_str!(
        "../../fixtures/local-admin-v2/capabilities-response.json"
    ))
    .unwrap();
    let caps: CapabilitiesResult = serde_json::from_value(cap_resp.result.unwrap()).unwrap();
    assert_eq!(caps.api_versions, vec![1, 2]);
    assert!(caps.write_actions.contains(&Action::UserCreate));

    let plan_bytes = include_bytes!("../../fixtures/local-admin-v2/plan-request.json");
    let plan_req = decode_request(plan_bytes).unwrap();
    assert_eq!(plan_req.method, Method::OperationsPlan);
    let plan_params: PlanParams = serde_json::from_value(plan_req.params).unwrap();
    assert_eq!(plan_params.action, Action::UserCreate);

    let err_resp: ResponseEnvelope =
        serde_json::from_str(include_str!("../../fixtures/local-admin-v2/error.json")).unwrap();
    assert_eq!(err_resp.error.unwrap().code, ErrorCode::RevisionConflict);
}

#[test]
fn rejects_unknown_methods_mixed_frames_and_duplicate_keys() {
    let base = json!({
        "request_id": "req-1",
        "version": 2,
        "product": "hub",
        "instance_id": "00000000-0000-4000-8000-000000000001",
        "method": "shell.exec",
        "params": {}
    });
    assert_eq!(
        decode::<Value>(&serde_json::to_vec(&base).unwrap()).err(),
        Some("not_supported")
    );

    let wrong_version = json!({
        "request_id": "req-1",
        "version": 3,
        "product": "hub",
        "instance_id": "00000000-0000-4000-8000-000000000001",
        "method": "capabilities",
        "params": {}
    });
    assert_eq!(
        decode::<Value>(&serde_json::to_vec(&wrong_version).unwrap()).err(),
        Some("not_supported")
    );

    let mixed = json!({
        "request_id": "req-1",
        "version": 2,
        "product": "hub",
        "instance_id": "00000000-0000-4000-8000-000000000001",
        "operation": "local_snapshot",
        "method": "capabilities",
        "params": {}
    });
    assert_eq!(
        decode::<Value>(&serde_json::to_vec(&mixed).unwrap()).err(),
        Some("invalid_request")
    );

    let dup_nested = br#"{"request_id":"req-1","version":2,"product":"hub","instance_id":"00000000-0000-4000-8000-000000000001","method":"operations.plan","params":{"a":1,"a":2}}"#;
    assert_eq!(decode::<Value>(dup_nested).err(), Some("invalid_request"));

    // v1 frames remain untouched and read-only.
    let v1_req = include_bytes!("../../fixtures/local-admin-v1/request.json");
    assert!(matches!(decode::<Value>(v1_req), Ok(Frame::Read(_))));
    let v1_bad_ver = br#"{"operation":"local_snapshot","version":2,"product":"hub","instance_id":"00000000-0000-4000-8000-000000000001","offset":0,"limit":10}"#;
    assert_eq!(decode::<Value>(v1_bad_ver).err(), Some("not_supported"));
}

#[test]
fn coordinator_enforces_revision_idempotency_expiry_and_onetime_delivery() {
    let dir = tempdir().unwrap();
    let mut coord = OperationCoordinator::open(dir.path());
    let rev1 = "rev:111111111111111111111111";
    let rev2 = "rev:222222222222222222222222";
    let now = 1_760_000_000;

    let plan_params = PlanParams {
        actor_id: "op-1".into(),
        session_id: "sess-1".into(),
        action: Action::SubscriptionCreate,
        resource_id: Some("00000000-0000-4000-8000-000000000099".into()),
        if_revision: Some(rev1.into()),
        if_digest: None,
        idempotency_key: "idem-001".into(),
        payload: json!({"policy": "cn-whitelist-v1"}),
    };
    let impact = PlanImpact {
        summary: "Create subscription".into(),
        affected_objects: vec!["device:00000000-0000-4000-8000-000000000099".into()],
        affects_connections: false,
        requires_restart: false,
        diff: json!({"policy": "cn-whitelist-v1"}),
        warnings: vec![],
    };

    // Stale if_revision rejected at plan time.
    assert_eq!(
        coord
            .create_plan(&plan_params, rev2, None, impact.clone(), now)
            .unwrap_err()
            .code,
        ErrorCode::RevisionConflict
    );

    let plan = coord
        .create_plan(&plan_params, rev1, None, impact.clone(), now)
        .unwrap();

    // Missing confirmation rejected.
    let mut commit = CommitParams {
        actor_id: "op-1".into(),
        session_id: "sess-1".into(),
        plan_id: plan.plan_id.clone(),
        idempotency_key: "idem-001".into(),
        expected_revision: Some(rev1.into()),
        expected_digest: None,
        confirm: false,
    };
    assert_eq!(
        coord
            .prepare_commit(&commit, rev1, None, now)
            .unwrap_err()
            .code,
        ErrorCode::ValidationFailed
    );

    // Concurrent CLI mutation (rev1 -> rev2) causes revision_conflict.
    commit.confirm = true;
    assert_eq!(
        coord
            .prepare_commit(&commit, rev2, None, now)
            .unwrap_err()
            .code,
        ErrorCode::RevisionConflict
    );

    // Wrong session rejected.
    let mut wrong_sess = commit.clone();
    wrong_sess.session_id = "sess-other".into();
    assert_eq!(
        coord
            .prepare_commit(&wrong_sess, rev1, None, now)
            .unwrap_err()
            .code,
        ErrorCode::PlanMismatch
    );

    // Expired plan rejected.
    assert_eq!(
        coord
            .prepare_commit(&commit, rev1, None, now + 301)
            .unwrap_err()
            .code,
        ErrorCode::PlanExpired
    );

    // Valid commit succeeds and persists durably.
    let CommitReady::Execute(ticket) = coord.prepare_commit(&commit, rev1, None, now + 5).unwrap()
    else {
        panic!("expected execute ticket");
    };
    let record = coord
        .record_outcome(
            &ticket,
            CommitOutcome {
                state: OperationState::Succeeded,
                revision_after: rev2.into(),
                summary: Some(json!({"subscription_id": "sub-1"})),
                error: None,
                delivery: Some((
                    "subscription_url".into(),
                    json!({"url": "https://hub.example.test/s/synthetic-secret"}),
                    "One-time link".into(),
                )),
            },
            now + 5,
        )
        .unwrap();
    assert!(record.has_delivery);

    // Replaying same idempotency key returns identical record without re-executing.
    let CommitReady::Replay(replayed) = coord.prepare_commit(&commit, rev2, None, now + 6).unwrap()
    else {
        panic!("expected idempotent replay");
    };
    assert_eq!(replayed.operation_id, record.operation_id);

    // Different idempotency key on consumed plan fails with plan_consumed.
    let mut reuse_plan = commit.clone();
    reuse_plan.idempotency_key = "idem-002".into();
    assert_eq!(
        coord
            .prepare_commit(&reuse_plan, rev2, None, now + 6)
            .unwrap_err()
            .code,
        ErrorCode::PlanConsumed
    );

    // Delivery bound to originating session, one-time consumption, never persisted to disk.
    let journal_text = std::fs::read_to_string(dir.path().join("v2-operations.json")).unwrap();
    assert!(!journal_text.contains("synthetic-secret"));

    let wrong_delivery = DeliveryParams {
        actor_id: "op-1".into(),
        session_id: "sess-other".into(),
        operation_id: record.operation_id.clone(),
    };
    assert_eq!(
        coord
            .consume_delivery(&wrong_delivery, now + 6)
            .unwrap_err()
            .code,
        ErrorCode::Forbidden
    );

    let ok_delivery = DeliveryParams {
        actor_id: "op-1".into(),
        session_id: "sess-1".into(),
        operation_id: record.operation_id.clone(),
    };
    let delivered = coord.consume_delivery(&ok_delivery, now + 6).unwrap();
    assert_eq!(delivered.kind, "subscription_url");
    assert!(delivered.one_time);

    // Second read fails with plan_consumed.
    assert_eq!(
        coord
            .consume_delivery(&ok_delivery, now + 7)
            .unwrap_err()
            .code,
        ErrorCode::PlanConsumed
    );

    // Durable journal survives restart and preserves idempotency without reviving secrets.
    let mut reopened = OperationCoordinator::open(dir.path());
    assert!(reopened.get_operation(&record.operation_id).is_some());
    assert!(matches!(
        reopened
            .prepare_commit(&commit, rev2, None, now + 8)
            .unwrap(),
        CommitReady::Replay(_)
    ));
    assert_eq!(
        reopened
            .consume_delivery(&ok_delivery, now + 8)
            .unwrap_err()
            .code,
        ErrorCode::PlanConsumed
    );
}

#[test]
fn sanitizes_paths_and_tokens_from_errors() {
    let msg = sanitize_message(
        "failed reading /home/operator/.local/state/secret https://hub.example/s/abc123 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\nsecond line",
    );
    assert!(!msg.contains("/home/operator"));
    assert!(!msg.contains("/s/abc123"));
    assert!(!msg.contains("0123456789abcdef0123456789abcdef"));
    assert!(!msg.contains("second line"));
}

#[test]
fn request_checks_instance_binding() {
    let req: Request = serde_json::from_slice(include_bytes!(
        "../../fixtures/local-admin-v2/capabilities-request.json"
    ))
    .unwrap();
    assert!(
        req.check_instance(Product::Hub, "00000000-0000-4000-8000-000000000001")
            .is_ok()
    );
    assert_eq!(
        req.check_instance(Product::Outpost, "00000000-0000-4000-8000-000000000001")
            .unwrap_err()
            .code,
        ErrorCode::WrongInstance
    );
}
