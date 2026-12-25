//! Public federation v1 wire types. Instance state and secrets at rest belong to the products.
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[cfg(feature = "native-pairing")]
pub mod native_pairing;

pub const VERSION: u8 = 1;
pub const INVITATION_TTL_SECS: u64 = 600;
pub const DEFAULT_LEASE_SECS: u64 = 259_200;
pub const DEFAULT_SYNC_SECS: u64 = 15;
pub const MAX_BODY_BYTES: usize = 1_048_576;

pub const BEGIN_PATH: &str = "/v1/pair/begin";
pub const CONFIRM_PATH: &str = "/v1/pair/{pair_id}/confirm";
pub const PAIR_PATH: &str = "/v1/pair/{pair_id}";
pub const SYNC_PATH: &str = "/v1/pair/{pair_id}/sync";
pub const TELEMETRY_PATH: &str = "/v1/pair/{pair_id}/telemetry";
pub const SUBSCRIPTION_PATH: &str = "/s/{subscription_token}";
pub const RULE_SET_PATH: &str = "/s/{subscription_token}/rules/{set}";

/// The wire format uses Unix seconds in UTC, with expiry at or before the current instant.
pub type Timestamp = i64;
pub type Revision = u64;
pub type Generation = u64;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(transparent)]
pub struct Secret(pub String);

impl std::fmt::Debug for Secret {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("[REDACTED]")
    }
}

fn wire_version<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<u8, D::Error> {
    let version = u8::deserialize(deserializer)?;
    if version != VERSION {
        return Err(serde::de::Error::custom("unsupported federation version"));
    }
    Ok(version)
}

macro_rules! contract {
    ($item:item) => {
        #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
        #[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
        #[serde(deny_unknown_fields)]
        $item
    };
}

contract! { pub struct PairBegin {
    #[serde(deserialize_with = "wire_version")]
    #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 1)))]
    pub version: u8,
    pub hub_id: Uuid,
    pub outpost_id: Uuid,
    pub attempt_id: Uuid,
    pub invitation: Secret,
    /// Lowercase hexadecimal SHA-256 of the decoded, 32-byte pairing token.
    pub token_digest: String,
    pub protocols: Vec<Protocol>,
}}

contract! { pub struct PairStatus {
    #[serde(deserialize_with = "wire_version")]
    #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 1)))]
    pub version: u8,
    pub hub_id: Uuid,
    pub outpost_id: Uuid,
    pub pair_id: Uuid,
    pub status: PairState,
    pub comparison_code: String,
    pub pending_until: Timestamp,
    pub hub_approved: bool,
    pub grant_confirmed: bool,
}}

contract! { pub struct PairConfirm {
    #[serde(deserialize_with = "wire_version")]
    #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 1)))]
    pub version: u8,
    pub hub_id: Uuid,
    pub outpost_id: Uuid,
    pub grant: Grant,
    pub endpoints: Vec<Endpoint>,
}}

contract! { pub struct Grant {
    pub grant_id: Uuid,
    pub pair_id: Uuid,
    pub revision: Revision,
    pub allowed_endpoint_ids: Vec<Uuid>,
    pub max_authorizations: u32,
    pub expires_at: Timestamp,
    pub enabled: bool,
}}

contract! { pub struct Endpoint {
    pub endpoint_id: Uuid,
    pub display_name: String,
    pub advertise_host: String,
    pub advertise_port: u16,
    pub enabled: bool,
    pub health: EndpointHealth,
    pub parameters: ClientParameters,
}}

contract! {
    #[serde(tag = "kind", rename_all = "snake_case")]
    pub enum ClientParameters {
        Hysteria2 { server_name: String },
        VlessReality { server_name: String, public_key: String, short_id: String },
    }
}

impl ClientParameters {
    pub fn protocol(&self) -> Protocol {
        match self {
            Self::Hysteria2 { .. } => Protocol::Hysteria2,
            Self::VlessReality { .. } => Protocol::VlessReality,
        }
    }
}

contract! {
    #[serde(rename_all = "snake_case")]
    #[derive(Copy)]
    pub enum Protocol { Hysteria2, VlessReality }
}

contract! {
    #[serde(rename_all = "snake_case")]
    #[derive(Copy)]
    pub enum EndpointHealth { Ready, Unknown, Unavailable }
}

contract! {
    #[serde(rename_all = "snake_case")]
    #[derive(Copy)]
    pub enum PairState { Pending, Accepted, Active, Suspended, Revoked, Cancelled, Expired }
}

contract! { pub struct DesiredAuthorization {
    pub authz_id: Uuid,
    pub grant_id: Uuid,
    pub endpoint_id: Uuid,
    pub state: DesiredState,
    pub generation: Generation,
    pub expires_at: Timestamp,
}}

contract! {
    #[serde(rename_all = "snake_case")]
    #[derive(Copy)]
    pub enum DesiredState { Active, Suspended, Revoked }
}

contract! { pub struct AppliedAuthorization {
    pub authz_id: Uuid,
    pub endpoint_id: Uuid,
    pub generation: Generation,
    pub status: AppliedState,
    pub credential: Option<ProxyCredential>,
    pub error_code: Option<ErrorCode>,
    pub observed_at: Timestamp,
    pub existing_connections: ConnectionDisposition,
}}

contract! {
    #[serde(rename_all = "snake_case")]
    #[derive(Copy)]
    pub enum AppliedState { Pending, Applied, Rejected, Revoked, Expired, Error }
}

contract! {
    #[serde(rename_all = "snake_case")]
    #[derive(Copy)]
    pub enum ConnectionDisposition { NotApplicable, Pending, Confirmed, Unsupported, Error }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields, tag = "kind", rename_all = "snake_case")]
pub enum ProxyCredential {
    Hysteria2 { password: Secret },
    VlessReality { uuid: Uuid },
}

impl std::fmt::Debug for ProxyCredential {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Hysteria2 { .. } => formatter.write_str("Hysteria2([REDACTED])"),
            Self::VlessReality { .. } => formatter.write_str("VlessReality([REDACTED])"),
        }
    }
}

contract! { pub struct SyncRequest {
    #[serde(deserialize_with = "wire_version")]
    #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 1)))]
    pub version: u8,
    pub hub_id: Uuid,
    pub outpost_id: Uuid,
    pub pair_id: Uuid,
    pub activate: bool,
    pub terminated: bool,
    pub acknowledged_revision: Revision,
    pub grant: Grant,
    pub endpoint_revision: Revision,
    pub endpoints: Vec<Endpoint>,
    pub applied: Vec<AppliedAuthorization>,
}}

contract! { pub struct SyncResponse {
    #[serde(deserialize_with = "wire_version")]
    #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 1)))]
    pub version: u8,
    pub hub_id: Uuid,
    pub outpost_id: Uuid,
    pub pair_id: Uuid,
    pub relationship: PairState,
    pub desired_revision: Revision,
    pub server_time: Timestamp,
    pub valid_until: Timestamp,
    pub desired: Vec<DesiredAuthorization>,
}}

contract! { pub struct Problem {
    #[serde(deserialize_with = "wire_version")]
    #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 1)))]
    pub version: u8,
    pub code: ErrorCode,
}}

contract! {
    #[serde(rename_all = "snake_case")]
    #[derive(Copy)]
    pub enum ErrorCode {
        InvalidRequest, Unauthorized, NotFound, Conflict, Expired, ScopeDenied,
        StaleRevision, RateLimited, Unavailable, EngineRejected,
    }
}

contract! {
    #[serde(rename_all = "kebab-case")]
    #[derive(Copy)]
    pub enum RuleSet { PrivateDomain, PrivateIp, CnDomain, CnIp, GfwDomain }
}

impl RuleSet {
    pub const ALL: [Self; 5] = [
        Self::PrivateDomain,
        Self::PrivateIp,
        Self::CnDomain,
        Self::CnIp,
        Self::GfwDomain,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PrivateDomain => "private-domain",
            Self::PrivateIp => "private-ip",
            Self::CnDomain => "cn-domain",
            Self::CnIp => "cn-ip",
            Self::GfwDomain => "gfw-domain",
        }
    }

    pub const fn behavior(self) -> &'static str {
        match self {
            Self::PrivateIp | Self::CnIp => "ipcidr",
            Self::PrivateDomain | Self::CnDomain | Self::GfwDomain => "domain",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|rule| rule.as_str() == value)
    }
}
