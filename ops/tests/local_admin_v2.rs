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

#[test]
fn mid_commit_crash_recovers_as_outcome_unknown_without_reexecution() {
    let dir = tempdir().unwrap();
    let rev1 = "rev:aaaaaaaaaaaaaaaaaaaaaaaa";
    let now = 1_760_000_100;

    let plan_params = PlanParams {
        actor_id: "op-crash".into(),
        session_id: "sess-crash".into(),
        action: Action::SubscriptionOnboard,
        resource_id: None,
        if_revision: Some(rev1.into()),
        if_digest: None,
        idempotency_key: "idem-mid-crash-1".into(),
        payload: json!({"user_name": "alice", "device_name": "phone"}),
    };
    let impact = PlanImpact {
        summary: "Onboard alice".into(),
        affected_objects: vec!["user:alice".into()],
        affects_connections: false,
        requires_restart: false,
        diff: json!({"user_name": "alice"}),
        warnings: vec![],
    };

    let (plan_id, op_id, commit) = {
        let mut coord = OperationCoordinator::open(dir.path());
        let plan = coord
            .create_plan(&plan_params, rev1, None, impact, now)
            .unwrap();
        let commit = CommitParams {
            actor_id: "op-crash".into(),
            session_id: "sess-crash".into(),
            plan_id: plan.plan_id.clone(),
            idempotency_key: "idem-mid-crash-1".into(),
            expected_revision: Some(rev1.into()),
            expected_digest: None,
            confirm: true,
        };
        let CommitReady::Execute(ticket) = coord.prepare_commit(&commit, rev1, None, now).unwrap()
        else {
            panic!("expected execute ticket");
        };

        // Write-ahead intent must ALREADY be persisted on disk as `running` BEFORE business execution.
        let disk_before_outcome =
            std::fs::read_to_string(dir.path().join("v2-operations.json")).unwrap();
        assert!(disk_before_outcome.contains(&ticket.operation_id));
        assert!(disk_before_outcome.contains("\"state\": \"running\""));

        // Concurrent/duplicate retry while still `running` must NOT produce a second Execute.
        assert_eq!(
            coord
                .prepare_commit(&commit, rev1, None, now + 1)
                .unwrap_err()
                .code,
            ErrorCode::RateLimited
        );
        let mut diff_key = commit.clone();
        diff_key.idempotency_key = "idem-mid-crash-other".into();
        assert_eq!(
            coord
                .prepare_commit(&diff_key, rev1, None, now + 1)
                .unwrap_err()
                .code,
            ErrorCode::PlanConsumed
        );

        // Simulate business write succeeding followed by immediate process crash before `record_outcome`.
        (plan.plan_id, ticket.operation_id.clone(), commit)
    };

    // Restart: coordinator must recover `running` -> `outcome_unknown` and persist it immediately.
    let mut reopened = OperationCoordinator::open(dir.path());
    let recovered = reopened.get_operation(&op_id).expect("recovered operation");
    assert_eq!(recovered.state, OperationState::OutcomeUnknown);
    assert_eq!(
        recovered.error.as_ref().map(|e| e.code),
        Some(ErrorCode::OutcomeUnknown)
    );
    assert!(!recovered.has_delivery);
    let disk_after_recovery =
        std::fs::read_to_string(dir.path().join("v2-operations.json")).unwrap();
    assert!(disk_after_recovery.contains("\"state\": \"outcome_unknown\""));

    // Post-crash retry with same idempotency_key replays `outcome_unknown` (never executes twice!).
    let CommitReady::Replay(replayed) = reopened
        .prepare_commit(&commit, "rev:bbbbbbbbbbbbbbbbbbbbbbbb", None, now + 5)
        .unwrap()
    else {
        panic!("expected replay of outcome_unknown");
    };
    assert_eq!(replayed.operation_id, op_id);
    assert_eq!(replayed.state, OperationState::OutcomeUnknown);

    // Post-crash retry with same plan_id and a new key is rejected as plan_consumed.
    let mut retry_new_key = commit.clone();
    retry_new_key.plan_id = plan_id;
    retry_new_key.idempotency_key = "idem-mid-crash-retry-2".into();
    assert_eq!(
        reopened
            .prepare_commit(&retry_new_key, rev1, None, now + 6)
            .unwrap_err()
            .code,
        ErrorCode::PlanConsumed
    );
}

#[test]
fn fault_injected_persist_failures_guard_before_and_after_execution() {
    let dir = tempdir().unwrap();
    let rev1 = "rev:cccccccccccccccccccccccc";
    let rev2 = "rev:dddddddddddddddddddddddd";
    let now = 1_760_000_200;
    let journal_path = dir.path().join("v2-operations.json");

    let mut coord = OperationCoordinator::open(dir.path());
    let plan_params = PlanParams {
        actor_id: "op-fault".into(),
        session_id: "sess-fault".into(),
        action: Action::UserCreate,
        resource_id: None,
        if_revision: Some(rev1.into()),
        if_digest: None,
        idempotency_key: "idem-fault-1".into(),
        payload: json!({"name": "fault-user"}),
    };
    let impact = PlanImpact {
        summary: "Create user".into(),
        affected_objects: vec!["user:fault-user".into()],
        affects_connections: false,
        requires_restart: false,
        diff: json!({"name": "fault-user"}),
        warnings: vec![],
    };
    let plan = coord
        .create_plan(&plan_params, rev1, None, impact, now)
        .unwrap();
    let commit = CommitParams {
        actor_id: "op-fault".into(),
        session_id: "sess-fault".into(),
        plan_id: plan.plan_id.clone(),
        idempotency_key: "idem-fault-1".into(),
        expected_revision: Some(rev1.into()),
        expected_digest: None,
        confirm: true,
    };

    // Part A: Inject persist failure BEFORE execution (directory blocks atomic rename even as root).
    std::fs::remove_file(&journal_path).unwrap();
    std::fs::create_dir(&journal_path).unwrap();
    assert_eq!(
        coord
            .prepare_commit(&commit, rev1, None, now)
            .unwrap_err()
            .code,
        ErrorCode::Unavailable
    );
    // Plan was NOT consumed and no operation record was leaked in memory.
    assert!(coord.list_operations().is_empty());
    std::fs::remove_dir(&journal_path).unwrap();

    // Now prepare_commit succeeds and persists `running` intent durably.
    let CommitReady::Execute(ticket) = coord.prepare_commit(&commit, rev1, None, now + 1).unwrap()
    else {
        panic!("expected execute after fault cleared");
    };
    let persisted_running = std::fs::read(&journal_path).unwrap();

    // Part B: Business write executes; inject journal persist failure during `record_outcome`.
    std::fs::remove_file(&journal_path).unwrap();
    std::fs::create_dir(&journal_path).unwrap();
    let err = coord
        .record_outcome(
            &ticket,
            CommitOutcome {
                state: OperationState::Succeeded,
                revision_after: rev2.into(),
                summary: Some(json!({"user_id": "u-1"})),
                error: None,
                delivery: Some((
                    "subscription_url".into(),
                    json!({"url": "https://example.test/s/never-dangling"}),
                    "notice".into(),
                )),
            },
            now + 2,
        )
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::OutcomeUnknown);
    assert!(coord.is_locked());
    assert_eq!(
        coord.journal_status().reason.as_deref(),
        Some("journal_persist_failed")
    );
    // Safe read-only inspection still returns outcome_unknown while mutations remain locked.
    let in_proc_op = coord.get_operation(&ticket.operation_id).unwrap();
    assert_eq!(in_proc_op.state, OperationState::OutcomeUnknown);
    assert!(!in_proc_op.has_delivery);
    assert_eq!(
        coord
            .prepare_commit(&commit, rev2, None, now + 3)
            .unwrap_err()
            .code,
        ErrorCode::Unavailable
    );

    // Restore the on-disk `running` journal (0600) left prior to the failed rename, then restart.
    std::fs::remove_dir(&journal_path).unwrap();
    std::fs::write(&journal_path, persisted_running).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&journal_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let mut reopened = OperationCoordinator::open(dir.path());
    assert!(!reopened.is_locked());
    let CommitReady::Replay(after_restart) = reopened
        .prepare_commit(&commit, rev2, None, now + 4)
        .unwrap()
    else {
        panic!("expected replay after restart");
    };
    assert_eq!(after_restart.operation_id, ticket.operation_id);
    assert_eq!(after_restart.state, OperationState::OutcomeUnknown);
}

#[test]
fn corrupt_unreadable_missing_incompatible_and_recovery_persist_failure_fail_closed() {
    use std::os::unix::fs::PermissionsExt;

    let rev1 = "rev:eeeeeeeeeeeeeeeeeeeeeeee";
    let now = 1_760_000_500;
    let plan_params = PlanParams {
        actor_id: "op-lock".into(),
        session_id: "sess-lock".into(),
        action: Action::UserCreate,
        resource_id: None,
        if_revision: Some(rev1.into()),
        if_digest: None,
        idempotency_key: "idem-lock-1".into(),
        payload: json!({"name": "blocked-user"}),
    };
    let impact = PlanImpact {
        summary: "Create user".into(),
        affected_objects: vec!["user:blocked-user".into()],
        affects_connections: false,
        requires_restart: false,
        diff: json!({"name": "blocked-user"}),
        warnings: vec![],
    };

    // 1. Malformed/corrupt journal -> locked, original bytes preserved untouched, writes blocked, reads allowed.
    let dir_corrupt = tempdir().unwrap();
    let corrupt_path = dir_corrupt.path().join("v2-operations.json");
    std::fs::write(&corrupt_path, b"{corrupt json !!!").unwrap();
    std::fs::set_permissions(&corrupt_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let mut c_corrupt = OperationCoordinator::open(dir_corrupt.path());
    assert!(c_corrupt.is_locked());
    assert_eq!(
        c_corrupt.journal_status().reason.as_deref(),
        Some("journal_corrupt")
    );
    assert_eq!(
        c_corrupt
            .create_plan(&plan_params, rev1, None, impact.clone(), now)
            .unwrap_err()
            .code,
        ErrorCode::Unavailable
    );
    assert_eq!(std::fs::read(&corrupt_path).unwrap(), b"{corrupt json !!!");
    assert!(c_corrupt.list_operations().is_empty());

    // Bounded native recovery archives corrupt file and unlocks after restart.
    let archived = OperationCoordinator::recover_journal(dir_corrupt.path(), true)
        .unwrap()
        .expect("corrupt archive path");
    assert_eq!(std::fs::read(&archived).unwrap(), b"{corrupt json !!!");
    let mut c_recovered = OperationCoordinator::open(dir_corrupt.path());
    assert!(!c_recovered.is_locked());
    assert!(
        c_recovered
            .create_plan(&plan_params, rev1, None, impact.clone(), now)
            .is_ok()
    );

    // 2. Permissive mode (0644) / symlink -> fail-closed journal_unreadable.
    let dir_mode = tempdir().unwrap();
    let mode_path = dir_mode.path().join("v2-operations.json");
    std::fs::write(&mode_path, br#"{"schema_version":1,"operations":[]}"#).unwrap();
    std::fs::set_permissions(&mode_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let c_mode = OperationCoordinator::open(dir_mode.path());
    assert!(c_mode.is_locked());
    assert_eq!(
        c_mode.journal_status().reason.as_deref(),
        Some("journal_unreadable")
    );

    let dir_sym = tempdir().unwrap();
    let real_target = dir_sym.path().join("other.json");
    std::fs::write(&real_target, br#"{"schema_version":1,"operations":[]}"#).unwrap();
    std::fs::set_permissions(&real_target, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::os::unix::fs::symlink(&real_target, dir_sym.path().join("v2-operations.json")).unwrap();
    let c_sym = OperationCoordinator::open(dir_sym.path());
    assert!(c_sym.is_locked());
    assert_eq!(
        c_sym.journal_status().reason.as_deref(),
        Some("journal_unreadable")
    );

    // 3. Incompatible schema version -> fail-closed journal_incompatible_schema.
    let dir_schema = tempdir().unwrap();
    let schema_path = dir_schema.path().join("v2-operations.json");
    std::fs::write(&schema_path, br#"{"schema_version":99,"operations":[]}"#).unwrap();
    std::fs::set_permissions(&schema_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let c_schema = OperationCoordinator::open(dir_schema.path());
    assert!(c_schema.is_locked());
    assert_eq!(
        c_schema.journal_status().reason.as_deref(),
        Some("journal_incompatible_schema")
    );

    // 4. Missing journal on an already-initialized instance -> fail-closed journal_missing_after_init.
    let dir_missing = tempdir().unwrap();
    let c_init = OperationCoordinator::open(dir_missing.path());
    assert!(!c_init.is_locked());
    drop(c_init);
    std::fs::remove_file(dir_missing.path().join("v2-operations.json")).unwrap();
    let mut c_missing = OperationCoordinator::open(dir_missing.path());
    assert!(c_missing.is_locked());
    assert_eq!(
        c_missing.journal_status().reason.as_deref(),
        Some("journal_missing_after_init")
    );
    assert_eq!(
        c_missing
            .create_plan(&plan_params, rev1, None, impact.clone(), now)
            .unwrap_err()
            .code,
        ErrorCode::Unavailable
    );

    // 5. Recovery persist failure when recovering a Running record (non-root read-only dir) -> locked.
    let dir_ro = tempdir().unwrap();
    {
        let mut c = OperationCoordinator::open(dir_ro.path());
        let plan = c
            .create_plan(&plan_params, rev1, None, impact.clone(), now)
            .unwrap();
        let commit = CommitParams {
            actor_id: "op-lock".into(),
            session_id: "sess-lock".into(),
            plan_id: plan.plan_id,
            idempotency_key: "idem-lock-1".into(),
            expected_revision: Some(rev1.into()),
            expected_digest: None,
            confirm: true,
        };
        let _ = c.prepare_commit(&commit, rev1, None, now).unwrap();
    }
    // Make dir read-only (0500) so atomic recovery persist fails under non-root.
    if unsafe { libc::geteuid() } != 0 {
        std::fs::set_permissions(dir_ro.path(), std::fs::Permissions::from_mode(0o500)).unwrap();
        let c_ro = OperationCoordinator::open(dir_ro.path());
        assert!(c_ro.is_locked());
        assert_eq!(
            c_ro.journal_status().reason.as_deref(),
            Some("journal_recovery_persist_failed")
        );
        // Recovered in-memory op is still visible for safe read-only diagnostics!
        let ops = c_ro.list_operations();
        assert_eq!(ops.len(), 1);
        assert_eq!(ops[0].state, OperationState::OutcomeUnknown);
        std::fs::set_permissions(dir_ro.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
}

#[test]
fn delivery_v1_ephemeral_binding_replay_and_secret_hygiene() {
    use ftlnav_ops::local_admin_v2::{DeliveryBinding, DeliveryCapabilities, ErrorBody};

    // Legacy capabilities without `delivery` deserialize cleanly to None.
    let legacy_cap: ResponseEnvelope = serde_json::from_str(include_str!(
        "../../fixtures/local-admin-v2/capabilities-response.json"
    ))
    .unwrap();
    let parsed_legacy: CapabilitiesResult =
        serde_json::from_value(legacy_cap.result.unwrap()).unwrap();
    assert!(parsed_legacy.delivery.is_none());

    // Delivery capabilities round-trip cleanly.
    let mut with_delivery = parsed_legacy.clone();
    with_delivery.delivery = Some(DeliveryCapabilities {
        api_version: 1,
        default_mode: "managed".into(),
        supported_modes: vec!["digest_only".into(), "managed".into()],
        vault_status: "ready".into(),
        vault_error: None,
        supports_reveal: true,
        supports_import: true,
        supports_mode_change: true,
        supports_managed_export: true,
        supported_clients: Some(vec!["clash".into()]),
        pilot_pairing: None,
    });
    let encoded = serde_json::to_value(&with_delivery).unwrap();
    let decoded: CapabilitiesResult = serde_json::from_value(encoded).unwrap();
    assert_eq!(decoded.delivery, with_delivery.delivery);

    // New methods and actions decode strictly; mode change is high-risk.
    assert!(Action::SubscriptionDeliveryMode.is_high_risk());
    assert!(Action::hub_supported().contains(&Action::SubscriptionDeliveryImport));
    assert!(Action::hub_supported().contains(&Action::SubscriptionDeliveryMode));
    let reveal_frame = json!({
        "request_id": "req-dlv-1",
        "version": 2,
        "product": "hub",
        "instance_id": "00000000-0000-4000-8000-000000000001",
        "method": "subscription.delivery.reveal",
        "params": {
            "actor_id": "op-1",
            "session_id": "sess-1",
            "subscription_id": "00000000-0000-4000-8000-000000000099",
            "confirm": true
        }
    });
    assert_eq!(
        decode_request(&serde_json::to_vec(&reveal_frame).unwrap())
            .unwrap()
            .method,
        Method::SubscriptionDeliveryReveal
    );

    // Ephemeral delivery slots enforce binding, TTL<=60s, live drift rejection, and PlanConsumed replay.
    let dir = tempdir().unwrap();
    let mut coord = OperationCoordinator::open(dir.path());
    let now = 1_760_000_000;
    let binding = DeliveryBinding {
        instance_id: "00000000-0000-4000-8000-000000000001".into(),
        subscription_id: "00000000-0000-4000-8000-000000000099".into(),
        url_generation: 2,
        digest_hex: "aa".repeat(32),
    };
    let ticket = coord
        .register_ephemeral_delivery(
            "op-1",
            "sess-1",
            "subscription_delivery".into(),
            json!({"url": "https://hub.example.test/s/canary_secret_0001"}),
            "Managed delivery".into(),
            Some(binding.clone()),
            300, // clamped to <= 60s
            now,
        )
        .unwrap();
    assert!(ticket.delivery_id.starts_with("dlv_"));

    // Wrong session gets Forbidden without consuming slot.
    let wrong_sess = DeliveryParams {
        actor_id: "op-1".into(),
        session_id: "sess-evil".into(),
        operation_id: ticket.delivery_id.clone(),
    };
    assert_eq!(
        coord
            .consume_delivery_checked(&wrong_sess, now + 5, |_| Ok(()))
            .unwrap_err()
            .code,
        ErrorCode::Forbidden
    );

    // Valid consume succeeds and verifies binding.
    let ok_params = DeliveryParams {
        actor_id: "op-1".into(),
        session_id: "sess-1".into(),
        operation_id: ticket.delivery_id.clone(),
    };
    let payload = coord
        .consume_delivery_checked(&ok_params, now + 5, |b| {
            assert_eq!(b, Some(&binding));
            Ok(())
        })
        .unwrap();
    assert_eq!(payload.kind, "subscription_delivery");

    // Replay of consumed ephemeral dlv_ returns PlanConsumed (not NotFound).
    assert_eq!(
        coord
            .consume_delivery_checked(&ok_params, now + 6, |_| Ok(()))
            .unwrap_err()
            .code,
        ErrorCode::PlanConsumed
    );

    // Live-state drift (e.g. rotation/revoke before consume) deletes slot atomically.
    let ticket2 = coord
        .register_ephemeral_delivery(
            "op-1",
            "sess-1",
            "subscription_delivery".into(),
            json!({"url": "https://hub.example.test/s/canary_secret_0002"}),
            "Managed delivery".into(),
            Some(binding.clone()),
            60,
            now,
        )
        .unwrap();
    let drift_params = DeliveryParams {
        actor_id: "op-1".into(),
        session_id: "sess-1".into(),
        operation_id: ticket2.delivery_id.clone(),
    };
    assert_eq!(
        coord
            .consume_delivery_checked(&drift_params, now + 1, |_| {
                Err(ErrorBody::new(
                    ErrorCode::RevisionConflict,
                    "url generation changed",
                ))
            })
            .unwrap_err()
            .code,
        ErrorCode::RevisionConflict
    );
    assert_eq!(
        coord
            .consume_delivery_checked(&drift_params, now + 2, |_| Ok(()))
            .unwrap_err()
            .code,
        ErrorCode::PlanConsumed
    );

    // TTL clamped to 60s -> expired at now + 61.
    let ticket3 = coord
        .register_ephemeral_delivery(
            "op-1",
            "sess-1",
            "subscription_delivery".into(),
            json!({"url": "https://hub.example.test/s/canary_secret_0003"}),
            "Managed delivery".into(),
            Some(binding),
            999,
            now,
        )
        .unwrap();
    assert_eq!(
        coord
            .consume_delivery_checked(
                &DeliveryParams {
                    actor_id: "op-1".into(),
                    session_id: "sess-1".into(),
                    operation_id: ticket3.delivery_id,
                },
                now + 61,
                |_| Ok(()),
            )
            .unwrap_err()
            .code,
        ErrorCode::PlanExpired
    );

    // CommitTicket Debug never dumps secret payload, and sanitize_message strips punctuation/URIs/base64/hex.
    let plan = coord
        .create_plan(
            &PlanParams {
                actor_id: "op-1".into(),
                session_id: "sess-1".into(),
                action: Action::SubscriptionDeliveryImport,
                resource_id: Some("00000000-0000-4000-8000-000000000099".into()),
                if_revision: Some("rev:1111".into()),
                if_digest: None,
                idempotency_key: "idem-imp-1".into(),
                payload: json!({"url": "https://hub.example.test/s/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}),
            },
            "rev:1111",
            None,
            PlanImpact {
                summary: "Import holder URL".into(),
                affected_objects: vec!["subscription:00000000-0000-4000-8000-000000000099".into()],
                affects_connections: false,
                requires_restart: false,
                diff: json!({"rotates_url": false}),
                warnings: vec![],
            },
            now,
        )
        .unwrap();
    let CommitReady::Execute(commit_ticket) = coord
        .prepare_commit(
            &CommitParams {
                actor_id: "op-1".into(),
                session_id: "sess-1".into(),
                plan_id: plan.plan_id,
                idempotency_key: "idem-imp-1".into(),
                expected_revision: Some("rev:1111".into()),
                expected_digest: None,
                confirm: true,
            },
            "rev:1111",
            None,
            now + 1,
        )
        .unwrap()
    else {
        panic!("expected execute");
    };
    let dbg = format!("{commit_ticket:?}");
    assert!(dbg.contains("[redacted]"));
    assert!(!dbg.contains("0123456789abcdef0123456789abcdef"));

    let redacted = sanitize_message(
        "bad value \"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\", key=(QWxhZGRpbjpvcGVuIHNlc2FtZTEyMzQ1Njc4OTAxMjM0NTY3ODkw), url='https://other.test/path'",
    );
    assert!(!redacted.contains("0123456789abcdef"));
    assert!(!redacted.contains("QWxhZGRp"));
    assert!(!redacted.contains("https://other.test"));
}
