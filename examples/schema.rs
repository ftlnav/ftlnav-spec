#[cfg(feature = "schema")]
use ftlnav_spec::*;

#[cfg(feature = "schema")]
fn main() {
    let schemas = serde_json::json!({
        "PairBegin": schemars::schema_for!(PairBegin),
        "PairStatus": schemars::schema_for!(PairStatus),
        "PairConfirm": schemars::schema_for!(PairConfirm),
        "SyncRequest": schemars::schema_for!(SyncRequest),
        "SyncResponse": schemars::schema_for!(SyncResponse),
        "Problem": schemars::schema_for!(Problem),
    });
    println!(
        "{}",
        serde_json::to_string_pretty(&schemas).expect("schema serialization")
    );
}

#[cfg(not(feature = "schema"))]
fn main() {
    eprintln!("Run with --features schema to generate the schemas");
}
