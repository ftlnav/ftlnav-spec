use ftlnav_spec::*;
use serde::{Deserialize, Serialize};

fn fixture<T: for<'a> Deserialize<'a> + Serialize>(source: &str) -> T {
    let decoded: T = serde_json::from_str(source).expect("fixture parses");
    let encoded = serde_json::to_value(&decoded).expect("fixture serializes");
    assert_eq!(
        encoded,
        serde_json::from_str::<serde_json::Value>(source).unwrap()
    );
    decoded
}

#[test]
fn shared_v1_wire_fixtures_round_trip() {
    let begin: PairBegin = fixture(include_str!("../fixtures/v1/begin.json"));
    let state: PairStatus = fixture(include_str!("../fixtures/v1/status.json"));
    let confirmation: PairConfirm = fixture(include_str!("../fixtures/v1/confirm.json"));
    let request: SyncRequest = fixture(include_str!("../fixtures/v1/sync-request.json"));
    let response: SyncResponse = fixture(include_str!("../fixtures/v1/sync-response.json"));
    let _: Problem = fixture(include_str!("../fixtures/v1/scope-denied.json"));
    assert_eq!(begin.version, VERSION);
    assert_eq!(request.pair_id, state.pair_id);
    assert_eq!(request.outpost_id, begin.outpost_id);
    assert_eq!(confirmation.grant, request.grant);
    assert_eq!(response.desired[0].grant_id, request.grant.grant_id);
    assert_eq!(
        response.desired[0].endpoint_id,
        request.endpoints[0].endpoint_id
    );
    assert!(!format!("{begin:?}").contains(&begin.invitation.0));
}

#[test]
fn unknown_rule_set_is_not_a_file_path() {
    assert_eq!(RuleSet::parse("cn-ip"), Some(RuleSet::CnIp));
    for name in ["../cn-ip", "cn-ip.mrs", "CN-IP"] {
        assert_eq!(RuleSet::parse(name), None);
    }
}

#[test]
fn reject_future_version_and_redact_credentials() {
    let mut value: serde_json::Value =
        serde_json::from_str(include_str!("../fixtures/v1/sync-response.json")).unwrap();
    value["version"] = 2.into();
    assert!(serde_json::from_value::<SyncResponse>(value).is_err());
    let credential = ProxyCredential::VlessReality {
        uuid: uuid::Uuid::nil(),
    };
    assert!(!format!("{credential:?}").contains(&uuid::Uuid::nil().to_string()));
}
