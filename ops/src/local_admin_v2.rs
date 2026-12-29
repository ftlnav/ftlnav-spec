//! Local Admin API v2 closed types, envelope validation, and atomic plan/commit
//! coordination. Local Admin v1 remains strictly read-only and byte-compatible.
use crate::private;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fmt, fs,
    io::Read,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};
use time::OffsetDateTime;

pub const VERSION: u16 = 2;
pub const SCHEMA_VERSION: u16 = 1;
pub const MAX_REQUEST_BYTES: usize = 65_536;
pub const MAX_RESPONSE_BYTES: usize = 1_048_576;
pub const DEFAULT_PLAN_TTL_SECS: i64 = 300;
pub const DEFAULT_DELIVERY_TTL_SECS: i64 = 180;
pub const DEFAULT_EPHEMERAL_DELIVERY_TTL_SECS: i64 = 60;
const MAX_PENDING_PLANS: usize = 64;
const MAX_DELIVERY_SLOTS: usize = 32;
const MAX_EPHEMERAL_DELIVERY_SLOTS: usize = 32;
const MAX_CONSUMED_EPHEMERAL_IDS: usize = 512;
const MAX_OPERATIONS_HISTORY: usize = 512;
const OPERATIONS_FILE: &str = "v2-operations.json";
const OPERATIONS_INIT_MARKER: &str = "v2-operations.initialized";
const JOURNAL_SCHEMA_VERSION: u16 = 1;
const MAX_JOURNAL_BYTES: u64 = 16 * 1024 * 1024;

static ID_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Product {
    Hub,
    Outpost,
}

impl Product {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Hub => "hub",
            Self::Outpost => "outpost",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub enum Method {
    #[serde(rename = "capabilities")]
    Capabilities,
    #[serde(rename = "status")]
    Status,
    #[serde(rename = "snapshot")]
    Snapshot,
    #[serde(rename = "health")]
    Health,
    #[serde(rename = "diagnostics.summary")]
    DiagnosticsSummary,
    #[serde(rename = "users.list")]
    UsersList,
    #[serde(rename = "users.get")]
    UsersGet,
    #[serde(rename = "devices.list")]
    DevicesList,
    #[serde(rename = "devices.get")]
    DevicesGet,
    #[serde(rename = "subscriptions.list")]
    SubscriptionsList,
    #[serde(rename = "subscriptions.get")]
    SubscriptionsGet,
    #[serde(rename = "routing.policy")]
    RoutingPolicy,
    #[serde(rename = "routing.list")]
    RoutingList,
    #[serde(rename = "rules.catalog")]
    RulesCatalog,
    #[serde(rename = "rules.search")]
    RulesSearch,
    #[serde(rename = "rules.explain")]
    RulesExplain,
    #[serde(rename = "federation.pairs")]
    FederationPairs,
    #[serde(rename = "federation.grants")]
    FederationGrants,
    #[serde(rename = "endpoints.list")]
    EndpointsList,
    #[serde(rename = "endpoints.get")]
    EndpointsGet,
    #[serde(rename = "cores.catalog")]
    CoresCatalog,
    #[serde(rename = "certificates.status")]
    CertificatesStatus,
    #[serde(rename = "beacon.status")]
    BeaconStatus,
    #[serde(rename = "lifecycle.status")]
    LifecycleStatus,
    #[serde(rename = "operations.get")]
    OperationsGet,
    #[serde(rename = "operations.list")]
    OperationsList,
    #[serde(rename = "operations.plan")]
    OperationsPlan,
    #[serde(rename = "operations.commit")]
    OperationsCommit,
    #[serde(rename = "operations.delivery")]
    OperationsDelivery,
    #[serde(rename = "telemetry.capabilities")]
    TelemetryCapabilities,
    #[serde(rename = "telemetry.snapshot")]
    TelemetrySnapshot,
    #[serde(rename = "telemetry.series")]
    TelemetrySeries,
    #[serde(rename = "telemetry.events")]
    TelemetryEvents,
    #[serde(rename = "telemetry.live_flows")]
    TelemetryLiveFlows,
    #[serde(rename = "telemetry.live_flows.touch_lease")]
    TelemetryLiveFlowsTouchLease,
    #[serde(rename = "telemetry.live_flows.stop_lease")]
    TelemetryLiveFlowsStopLease,
    #[serde(rename = "telemetry.live_flows.clear")]
    TelemetryLiveFlowsClear,
    #[serde(rename = "telemetry.live_flows.configure")]
    TelemetryLiveFlowsConfigure,
    #[serde(rename = "subscription.delivery.reveal")]
    SubscriptionDeliveryReveal,
    #[serde(rename = "subscription.delivery.export")]
    SubscriptionDeliveryExport,
    #[serde(rename = "pilot.pairing.list")]
    PilotPairingList,
    #[serde(rename = "service_probes.get")]
    ServiceProbesGet,
}

impl Method {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Capabilities => "capabilities",
            Self::Status => "status",
            Self::Snapshot => "snapshot",
            Self::Health => "health",
            Self::DiagnosticsSummary => "diagnostics.summary",
            Self::UsersList => "users.list",
            Self::UsersGet => "users.get",
            Self::DevicesList => "devices.list",
            Self::DevicesGet => "devices.get",
            Self::SubscriptionsList => "subscriptions.list",
            Self::SubscriptionsGet => "subscriptions.get",
            Self::RoutingPolicy => "routing.policy",
            Self::RoutingList => "routing.list",
            Self::RulesCatalog => "rules.catalog",
            Self::RulesSearch => "rules.search",
            Self::RulesExplain => "rules.explain",
            Self::FederationPairs => "federation.pairs",
            Self::FederationGrants => "federation.grants",
            Self::EndpointsList => "endpoints.list",
            Self::EndpointsGet => "endpoints.get",
            Self::CoresCatalog => "cores.catalog",
            Self::CertificatesStatus => "certificates.status",
            Self::BeaconStatus => "beacon.status",
            Self::LifecycleStatus => "lifecycle.status",
            Self::OperationsGet => "operations.get",
            Self::OperationsList => "operations.list",
            Self::OperationsPlan => "operations.plan",
            Self::OperationsCommit => "operations.commit",
            Self::OperationsDelivery => "operations.delivery",
            Self::TelemetryCapabilities => "telemetry.capabilities",
            Self::TelemetrySnapshot => "telemetry.snapshot",
            Self::TelemetrySeries => "telemetry.series",
            Self::TelemetryEvents => "telemetry.events",
            Self::TelemetryLiveFlows => "telemetry.live_flows",
            Self::TelemetryLiveFlowsTouchLease => "telemetry.live_flows.touch_lease",
            Self::TelemetryLiveFlowsStopLease => "telemetry.live_flows.stop_lease",
            Self::TelemetryLiveFlowsClear => "telemetry.live_flows.clear",
            Self::TelemetryLiveFlowsConfigure => "telemetry.live_flows.configure",
            Self::SubscriptionDeliveryReveal => "subscription.delivery.reveal",
            Self::SubscriptionDeliveryExport => "subscription.delivery.export",
            Self::PilotPairingList => "pilot.pairing.list",
            Self::ServiceProbesGet => "service_probes.get",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub enum Action {
    #[serde(rename = "user.create")]
    UserCreate,
    #[serde(rename = "user.rename")]
    UserRename,
    #[serde(rename = "user.set_enabled")]
    UserSetEnabled,
    #[serde(rename = "user.delete")]
    UserDelete,
    #[serde(rename = "device.create")]
    DeviceCreate,
    #[serde(rename = "device.rename")]
    DeviceRename,
    #[serde(rename = "device.set_enabled")]
    DeviceSetEnabled,
    #[serde(rename = "device.revoke")]
    DeviceRevoke,
    #[serde(rename = "subscription.onboard")]
    SubscriptionOnboard,
    #[serde(rename = "subscription.create")]
    SubscriptionCreate,
    #[serde(rename = "subscription.edit")]
    SubscriptionEdit,
    #[serde(rename = "subscription.transition")]
    SubscriptionTransition,
    #[serde(rename = "subscription.rotate_url")]
    SubscriptionRotateUrl,
    #[serde(rename = "subscription.rotate_credentials")]
    SubscriptionRotateCredentials,
    #[serde(rename = "subscription.export")]
    SubscriptionExport,
    #[serde(rename = "subscription.delivery.import")]
    SubscriptionDeliveryImport,
    #[serde(rename = "subscription.delivery.mode")]
    SubscriptionDeliveryMode,
    #[serde(rename = "pilot.pairing.issue")]
    PilotPairingIssue,
    #[serde(rename = "pilot.pairing.approve")]
    PilotPairingApprove,
    #[serde(rename = "pilot.pairing.cancel")]
    PilotPairingCancel,
    #[serde(rename = "pilot.device.reapprove")]
    PilotDeviceReapprove,
    #[serde(rename = "pilot.device.revoke")]
    PilotDeviceRevoke,
    #[serde(rename = "pilot.device.set_capabilities")]
    PilotDeviceSetCapabilities,
    #[serde(rename = "service_probes.set")]
    ServiceProbesSet,
    #[serde(rename = "routing.set_default")]
    RoutingSetDefault,
    #[serde(rename = "rules.refresh")]
    RulesRefresh,
    #[serde(rename = "rules.stage")]
    RulesStage,
    #[serde(rename = "rules.activate")]
    RulesActivate,
    #[serde(rename = "rules.rollback")]
    RulesRollback,
    #[serde(rename = "federation.invite")]
    FederationInvite,
    #[serde(rename = "federation.invite_cancel")]
    FederationInviteCancel,
    #[serde(rename = "federation.approve")]
    FederationApprove,
    #[serde(rename = "federation.join")]
    FederationJoin,
    #[serde(rename = "federation.grant_upsert")]
    FederationGrantUpsert,
    #[serde(rename = "federation.revoke_pair")]
    FederationRevokePair,
    #[serde(rename = "endpoint.edit")]
    EndpointEdit,
    #[serde(rename = "core.use")]
    CoreUse,
    #[serde(rename = "core.rollback")]
    CoreRollback,
    #[serde(rename = "certificate.renew")]
    CertificateRenew,
    #[serde(rename = "certificate.schedule")]
    CertificateSchedule,
    #[serde(rename = "beacon.reload")]
    BeaconReload,
    #[serde(rename = "beacon.renew")]
    BeaconRenew,
    #[serde(rename = "beacon.schedule")]
    BeaconSchedule,
    #[serde(rename = "backup.create")]
    BackupCreate,
}

impl Action {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::UserCreate => "user.create",
            Self::UserRename => "user.rename",
            Self::UserSetEnabled => "user.set_enabled",
            Self::UserDelete => "user.delete",
            Self::DeviceCreate => "device.create",
            Self::DeviceRename => "device.rename",
            Self::DeviceSetEnabled => "device.set_enabled",
            Self::DeviceRevoke => "device.revoke",
            Self::SubscriptionOnboard => "subscription.onboard",
            Self::SubscriptionCreate => "subscription.create",
            Self::SubscriptionEdit => "subscription.edit",
            Self::SubscriptionTransition => "subscription.transition",
            Self::SubscriptionRotateUrl => "subscription.rotate_url",
            Self::SubscriptionRotateCredentials => "subscription.rotate_credentials",
            Self::SubscriptionExport => "subscription.export",
            Self::SubscriptionDeliveryImport => "subscription.delivery.import",
            Self::SubscriptionDeliveryMode => "subscription.delivery.mode",
            Self::PilotPairingIssue => "pilot.pairing.issue",
            Self::PilotPairingApprove => "pilot.pairing.approve",
            Self::PilotPairingCancel => "pilot.pairing.cancel",
            Self::PilotDeviceReapprove => "pilot.device.reapprove",
            Self::PilotDeviceRevoke => "pilot.device.revoke",
            Self::PilotDeviceSetCapabilities => "pilot.device.set_capabilities",
            Self::ServiceProbesSet => "service_probes.set",
            Self::RoutingSetDefault => "routing.set_default",
            Self::RulesRefresh => "rules.refresh",
            Self::RulesStage => "rules.stage",
            Self::RulesActivate => "rules.activate",
            Self::RulesRollback => "rules.rollback",
            Self::FederationInvite => "federation.invite",
            Self::FederationInviteCancel => "federation.invite_cancel",
            Self::FederationApprove => "federation.approve",
            Self::FederationJoin => "federation.join",
            Self::FederationGrantUpsert => "federation.grant_upsert",
            Self::FederationRevokePair => "federation.revoke_pair",
            Self::EndpointEdit => "endpoint.edit",
            Self::CoreUse => "core.use",
            Self::CoreRollback => "core.rollback",
            Self::CertificateRenew => "certificate.renew",
            Self::CertificateSchedule => "certificate.schedule",
            Self::BeaconReload => "beacon.reload",
            Self::BeaconRenew => "beacon.renew",
            Self::BeaconSchedule => "beacon.schedule",
            Self::BackupCreate => "backup.create",
        }
    }

    pub fn hub_supported() -> &'static [Action] {
        &[
            Self::UserCreate,
            Self::UserRename,
            Self::UserSetEnabled,
            Self::UserDelete,
            Self::DeviceCreate,
            Self::DeviceRename,
            Self::DeviceSetEnabled,
            Self::DeviceRevoke,
            Self::SubscriptionOnboard,
            Self::SubscriptionCreate,
            Self::SubscriptionEdit,
            Self::SubscriptionTransition,
            Self::SubscriptionRotateUrl,
            Self::SubscriptionRotateCredentials,
            Self::SubscriptionExport,
            Self::SubscriptionDeliveryImport,
            Self::SubscriptionDeliveryMode,
            Self::PilotPairingIssue,
            Self::PilotPairingApprove,
            Self::PilotPairingCancel,
            Self::PilotDeviceReapprove,
            Self::PilotDeviceRevoke,
            Self::PilotDeviceSetCapabilities,
            Self::ServiceProbesSet,
            Self::RoutingSetDefault,
            Self::RulesRefresh,
            Self::RulesStage,
            Self::RulesActivate,
            Self::RulesRollback,
            Self::FederationInvite,
            Self::FederationInviteCancel,
            Self::FederationApprove,
            Self::FederationRevokePair,
            Self::CertificateRenew,
            Self::CertificateSchedule,
            Self::BackupCreate,
        ]
    }

    pub fn outpost_supported() -> &'static [Action] {
        &[
            Self::FederationJoin,
            Self::FederationGrantUpsert,
            Self::FederationRevokePair,
            Self::EndpointEdit,
            Self::CoreUse,
            Self::CoreRollback,
            Self::CertificateRenew,
            Self::CertificateSchedule,
            Self::BeaconReload,
            Self::BeaconRenew,
            Self::BeaconSchedule,
            Self::BackupCreate,
        ]
    }

    pub fn is_high_risk(self) -> bool {
        matches!(
            self,
            Self::UserDelete
                | Self::DeviceRevoke
                | Self::SubscriptionTransition
                | Self::SubscriptionRotateUrl
                | Self::SubscriptionRotateCredentials
                | Self::SubscriptionDeliveryMode
                | Self::PilotPairingApprove
                | Self::PilotDeviceReapprove
                | Self::PilotDeviceRevoke
                | Self::PilotDeviceSetCapabilities
                | Self::RulesActivate
                | Self::RulesRollback
                | Self::FederationApprove
                | Self::FederationGrantUpsert
                | Self::FederationRevokePair
                | Self::EndpointEdit
                | Self::CoreUse
                | Self::CoreRollback
                | Self::CertificateRenew
                | Self::BeaconReload
                | Self::BeaconRenew
        )
    }

    pub fn supports_delivery(self) -> bool {
        matches!(
            self,
            Self::SubscriptionOnboard
                | Self::SubscriptionCreate
                | Self::SubscriptionRotateUrl
                | Self::SubscriptionExport
                | Self::FederationInvite
                | Self::PilotPairingIssue
        )
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    InvalidRequest,
    WrongInstance,
    Forbidden,
    NotSupported,
    NotFound,
    ValidationFailed,
    RevisionConflict,
    PlanExpired,
    PlanConsumed,
    PlanMismatch,
    RateLimited,
    TooLarge,
    Timeout,
    Unavailable,
    OutcomeUnknown,
}

impl ErrorCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InvalidRequest => "invalid_request",
            Self::WrongInstance => "wrong_instance",
            Self::Forbidden => "forbidden",
            Self::NotSupported => "not_supported",
            Self::NotFound => "not_found",
            Self::ValidationFailed => "validation_failed",
            Self::RevisionConflict => "revision_conflict",
            Self::PlanExpired => "plan_expired",
            Self::PlanConsumed => "plan_consumed",
            Self::PlanMismatch => "plan_mismatch",
            Self::RateLimited => "rate_limited",
            Self::TooLarge => "too_large",
            Self::Timeout => "timeout",
            Self::Unavailable => "unavailable",
            Self::OutcomeUnknown => "outcome_unknown",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErrorBody {
    pub code: ErrorCode,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retryable: Option<bool>,
}

impl ErrorBody {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: sanitize_message(&message.into()),
            retryable: matches!(
                code,
                ErrorCode::RateLimited
                    | ErrorCode::Timeout
                    | ErrorCode::Unavailable
                    | ErrorCode::OutcomeUnknown
            )
            .then_some(true),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub request_id: String,
    pub version: u16,
    pub product: Product,
    pub instance_id: String,
    pub method: Method,
    #[serde(default = "empty_object")]
    pub params: Value,
}

fn empty_object() -> Value {
    Value::Object(serde_json::Map::new())
}

impl Request {
    pub fn validate(&self) -> Result<(), ErrorBody> {
        if self.version != VERSION {
            return Err(ErrorBody::new(
                ErrorCode::NotSupported,
                "requested local admin version is not supported",
            ));
        }
        if !valid_id(&self.request_id, 64) {
            return Err(ErrorBody::new(
                ErrorCode::InvalidRequest,
                "request_id must be 1-64 safe ASCII characters",
            ));
        }
        if !is_uuid(&self.instance_id) {
            return Err(ErrorBody::new(
                ErrorCode::InvalidRequest,
                "instance_id must be a canonical UUID",
            ));
        }
        if !self.params.is_object() {
            return Err(ErrorBody::new(
                ErrorCode::InvalidRequest,
                "params must be a JSON object",
            ));
        }
        Ok(())
    }

    pub fn check_instance(&self, product: Product, instance_id: &str) -> Result<(), ErrorBody> {
        if self.product != product || self.instance_id != instance_id {
            return Err(ErrorBody::new(
                ErrorCode::WrongInstance,
                "product or instance identity does not match",
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResponseEnvelope {
    pub request_id: String,
    pub version: u16,
    pub instance_id: String,
    pub schema_version: u16,
    pub revision: String,
    pub observed_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<ErrorBody>,
}

impl ResponseEnvelope {
    pub fn ok(
        request_id: String,
        instance_id: String,
        revision: String,
        observed_at: String,
        result: Value,
    ) -> Self {
        Self {
            request_id,
            version: VERSION,
            instance_id,
            schema_version: SCHEMA_VERSION,
            revision,
            observed_at,
            result: Some(result),
            error: None,
        }
    }

    pub fn err(
        request_id: String,
        instance_id: String,
        revision: String,
        observed_at: String,
        error: ErrorBody,
    ) -> Self {
        Self {
            request_id,
            version: VERSION,
            instance_id,
            schema_version: SCHEMA_VERSION,
            revision,
            observed_at,
            result: None,
            error: Some(error),
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>, ErrorBody> {
        let bytes = serde_json::to_vec(self)
            .map_err(|_| ErrorBody::new(ErrorCode::Unavailable, "could not encode response"))?;
        if bytes.len() > MAX_RESPONSE_BYTES {
            return Err(ErrorBody::new(
                ErrorCode::TooLarge,
                "response exceeds 1 MiB transport bound",
            ));
        }
        Ok(bytes)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PilotPairingCapabilities {
    pub status: String,
    pub spec_version: u16,
    pub uri_scheme: String,
    pub max_bytes: usize,
    pub ttl_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hub_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hub_origin: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hub_verify_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hub_key_fingerprint: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeliveryCapabilities {
    pub api_version: u16,
    pub default_mode: String,
    pub supported_modes: Vec<String>,
    pub vault_status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_error: Option<String>,
    pub supports_reveal: bool,
    pub supports_import: bool,
    pub supports_mode_change: bool,
    pub supports_managed_export: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supported_clients: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pilot_pairing: Option<PilotPairingCapabilities>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoutingTraceCapabilities {
    pub api_version: u16,
    pub supports_overrides: bool,
    pub supports_step_trace: bool,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LiveFlowMode {
    Off,
    #[default]
    OnDemand,
    AlwaysOn,
}

impl LiveFlowMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::OnDemand => "on_demand",
            Self::AlwaysOn => "always_on",
        }
    }
}

pub const DEFAULT_LIVE_FLOW_BUFFER_EVENTS: usize = 500;
pub const MAX_LIVE_FLOW_BUFFER_BYTES: usize = 512 * 1024;
pub const DEFAULT_LIVE_FLOW_GRACE_SECS: u64 = 300;
pub const MIN_LIVE_FLOW_GRACE_SECS: u64 = 60;
pub const MAX_LIVE_FLOW_GRACE_SECS: u64 = 1800;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LiveFlowCapabilities {
    pub api_version: u16,
    pub supported: bool,
    pub modes: Vec<String>,
    pub max_buffer_events: usize,
    pub max_buffer_bytes: usize,
    pub default_grace_secs: u64,
    pub min_grace_secs: u64,
    pub max_grace_secs: u64,
    pub protocols: Vec<String>,
    pub in_memory_only: bool,
    pub includes_direct_traffic: bool,
    #[serde(default)]
    pub geoip_mmdb_loaded: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GeoPoint {
    pub label: String,
    pub lat: f64,
    pub lon: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country_code: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LiveFlowTargetGeo {
    pub country_code: String,
    pub country_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub city: Option<String>,
    pub lat: f64,
    pub lon: f64,
    pub source: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LiveFlowEvent {
    pub seq: u64,
    pub observed_at: String,
    pub endpoint_id: String,
    pub protocol: String,
    pub network: String,
    pub target_host: String,
    pub target_port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization_id: Option<String>,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_geo: Option<LiveFlowTargetGeo>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LiveFlowAuthOnline {
    pub authorization_id: String,
    pub protocol: String,
    pub endpoint_id: String,
    pub online_count: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LiveFlowSnapshot {
    pub mode: LiveFlowMode,
    pub capturing: bool,
    pub grace_secs: u64,
    pub clear_on_idle: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_expires_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_remaining_secs: Option<u64>,
    pub latest_seq: u64,
    pub dropped_events: u64,
    pub buffered_events: usize,
    pub max_buffer_events: usize,
    pub includes_direct_traffic: bool,
    pub online_by_auth: Vec<LiveFlowAuthOnline>,
    pub items: Vec<LiveFlowEvent>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LiveFlowQueryParams {
    #[serde(default)]
    pub since_seq: Option<u64>,
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub protocol: Option<String>,
    #[serde(default)]
    pub endpoint_id: Option<String>,
    #[serde(default)]
    pub authorization_id: Option<String>,
    #[serde(default)]
    pub network: Option<String>,
    #[serde(default)]
    pub query: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LiveFlowTouchLeaseParams {
    #[serde(default)]
    pub ttl_secs: Option<u64>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LiveFlowStopLeaseParams {
    #[serde(default)]
    pub clear: Option<bool>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LiveFlowConfigureParams {
    pub mode: LiveFlowMode,
    #[serde(default)]
    pub grace_secs: Option<u64>,
    #[serde(default)]
    pub clear_on_idle: Option<bool>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientRoutingCapabilities {
    pub api_version: u16,
    pub supported_routing_modes: Vec<String>,
    pub default_routing_mode: String,
    pub supported_group_naming_presets: Vec<String>,
    pub default_group_naming_preset: String,
    pub logical_slots: Vec<String>,
    pub supports_simulated_group_selection: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilitiesResult {
    pub api_versions: Vec<u16>,
    pub schema_version: u16,
    pub product: Product,
    pub instance_id: String,
    pub name: String,
    pub product_version: String,
    pub read_methods: Vec<Method>,
    pub write_actions: Vec<Action>,
    pub controlled_cli_only: Vec<String>,
    pub permissions: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery: Option<DeliveryCapabilities>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub routing_trace: Option<RoutingTraceCapabilities>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub live_flows: Option<LiveFlowCapabilities>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_routing: Option<ClientRoutingCapabilities>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub geo_location: Option<GeoPoint>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListParams {
    #[serde(default)]
    pub offset: u32,
    #[serde(default = "default_limit")]
    pub limit: u16,
    #[serde(default)]
    pub cursor: Option<String>,
    #[serde(default)]
    pub search: Option<String>,
}

fn default_limit() -> u16 {
    50
}

impl ListParams {
    pub fn validate(&self) -> Result<usize, ErrorBody> {
        if !(1..=100).contains(&self.limit) || self.offset > 1_000_000 {
            return Err(ErrorBody::new(
                ErrorCode::InvalidRequest,
                "pagination offset or limit out of bounds",
            ));
        }
        if let Some(search) = &self.search
            && search.len() > 128
        {
            return Err(ErrorBody::new(
                ErrorCode::ValidationFailed,
                "search query exceeds 128 bytes",
            ));
        }
        if let Some(cursor) = &self.cursor {
            let parsed = cursor.parse::<u32>().map_err(|_| {
                ErrorBody::new(ErrorCode::InvalidRequest, "invalid pagination cursor")
            })?;
            if parsed > 1_000_000 {
                return Err(ErrorBody::new(
                    ErrorCode::InvalidRequest,
                    "pagination cursor out of bounds",
                ));
            }
            return Ok(parsed as usize);
        }
        Ok(self.offset as usize)
    }

    pub fn page<T>(&self, items: Vec<T>) -> Result<(Vec<T>, Option<String>, usize), ErrorBody> {
        let start = self.validate()?;
        let total = items.len();
        let limit = usize::from(self.limit);
        let page: Vec<T> = items.into_iter().skip(start).take(limit).collect();
        let next = if start + page.len() < total {
            Some((start + page.len()).to_string())
        } else {
            None
        };
        Ok((page, next, total))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdParams {
    pub id: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RulesSearchParams {
    pub set: String,
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub offset: usize,
    #[serde(default = "default_rules_limit")]
    pub limit: usize,
}

fn default_rules_limit() -> usize {
    25
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RulesExplainParams {
    pub target: String,
    #[serde(default)]
    pub policy: Option<String>,
    #[serde(default)]
    pub subscription_id: Option<String>,
    #[serde(default)]
    pub overrides: Vec<String>,
    #[serde(default)]
    pub group_selection: Option<BTreeMap<String, String>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanParams {
    pub actor_id: String,
    pub session_id: String,
    pub action: Action,
    #[serde(default)]
    pub resource_id: Option<String>,
    #[serde(default)]
    pub if_revision: Option<String>,
    #[serde(default)]
    pub if_digest: Option<String>,
    pub idempotency_key: String,
    #[serde(default = "empty_object")]
    pub payload: Value,
}

impl PlanParams {
    pub fn validate(&self) -> Result<(), ErrorBody> {
        if !valid_id(&self.actor_id, 64)
            || !valid_id(&self.session_id, 64)
            || !valid_id(&self.idempotency_key, 96)
        {
            return Err(ErrorBody::new(
                ErrorCode::ValidationFailed,
                "actor_id, session_id, and idempotency_key must be non-empty safe identifiers",
            ));
        }
        if let Some(res) = &self.resource_id
            && !valid_id(res, 96)
        {
            return Err(ErrorBody::new(
                ErrorCode::ValidationFailed,
                "resource_id contains invalid characters",
            ));
        }
        if !self.payload.is_object() {
            return Err(ErrorBody::new(
                ErrorCode::ValidationFailed,
                "plan payload must be a JSON object",
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanImpact {
    pub summary: String,
    pub affected_objects: Vec<String>,
    pub affects_connections: bool,
    pub requires_restart: bool,
    pub diff: Value,
    pub warnings: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanResult {
    pub plan_id: String,
    pub action: Action,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_id: Option<String>,
    pub expected_revision: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_digest: Option<String>,
    pub payload_digest: String,
    pub expires_at: String,
    pub confirmation_required: bool,
    pub high_risk: bool,
    pub impact: PlanImpact,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommitParams {
    pub actor_id: String,
    pub session_id: String,
    pub plan_id: String,
    pub idempotency_key: String,
    #[serde(default)]
    pub expected_revision: Option<String>,
    #[serde(default)]
    pub expected_digest: Option<String>,
    #[serde(default)]
    pub confirm: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeliveryParams {
    pub actor_id: String,
    pub session_id: String,
    pub operation_id: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeliveryRevealParams {
    pub actor_id: String,
    pub session_id: String,
    pub subscription_id: String,
    #[serde(default)]
    pub expected_url_generation: Option<u64>,
    #[serde(default)]
    pub include_yaml: bool,
    #[serde(default)]
    pub confirm: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeliveryExportParams {
    pub actor_id: String,
    pub session_id: String,
    pub subscription_id: String,
    pub format: String,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub expected_url_generation: Option<u64>,
    #[serde(default)]
    pub confirm: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeliveryBinding {
    pub instance_id: String,
    pub subscription_id: String,
    pub url_generation: u64,
    pub digest_hex: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EphemeralDeliveryTicket {
    pub delivery_id: String,
    pub expires_at: String,
    pub one_time: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationState {
    Planned,
    Running,
    Succeeded,
    Failed,
    Conflict,
    Pending,
    OutcomeUnknown,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationRecord {
    pub operation_id: String,
    pub plan_id: String,
    pub idempotency_key: String,
    pub actor_id: String,
    pub action: Action,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_id: Option<String>,
    pub state: OperationState,
    pub created_at: String,
    pub updated_at: String,
    pub revision_before: String,
    pub revision_after: String,
    pub has_delivery: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<ErrorBody>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeliveryPayload {
    pub kind: String,
    pub content: Value,
    pub notice: String,
    pub expires_at: String,
    pub one_time: bool,
}

struct StoredPlan {
    plan_id: String,
    actor_id: String,
    session_id: String,
    action: Action,
    resource_id: Option<String>,
    idempotency_key: String,
    expected_revision: String,
    expected_digest: Option<String>,
    payload_digest: String,
    payload: Value,
    expires_unix: i64,
    confirmation_required: bool,
    consumed: bool,
}

impl Drop for StoredPlan {
    fn drop(&mut self) {
        scrub_json_value(&mut self.payload);
    }
}

struct DeliverySlot {
    actor_id: String,
    session_id: String,
    expires_unix: i64,
    binding: Option<DeliveryBinding>,
    payload: DeliveryPayload,
}

impl Drop for DeliverySlot {
    fn drop(&mut self) {
        scrub_json_value(&mut self.payload.content);
    }
}

/// Best-effort in-memory overwrite of string buffers inside a JSON value before drop.
pub fn scrub_json_value(value: &mut Value) {
    match value {
        Value::String(s) => {
            // SAFETY: Overwriting UTF-8 string bytes with 0x00 keeps valid UTF-8.
            unsafe {
                s.as_bytes_mut().fill(0);
            }
            s.clear();
        }
        Value::Array(items) => {
            for item in items.iter_mut() {
                scrub_json_value(item);
            }
            items.clear();
        }
        Value::Object(map) => {
            for (_, v) in map.iter_mut() {
                scrub_json_value(v);
            }
            map.clear();
        }
        _ => {}
    }
    *value = Value::Null;
}

fn default_journal_schema_version() -> u16 {
    JOURNAL_SCHEMA_VERSION
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedOperations {
    #[serde(default = "default_journal_schema_version")]
    schema_version: u16,
    operations: Vec<OperationRecord>,
}

impl Default for PersistedOperations {
    fn default() -> Self {
        Self {
            schema_version: JOURNAL_SCHEMA_VERSION,
            operations: Vec::new(),
        }
    }
}

/// Sanitized health and write-lock diagnostics for the durable operation journal.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JournalStatus {
    pub healthy: bool,
    pub locked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cli_recovery_hint: Option<String>,
}

impl JournalStatus {
    fn ok() -> Self {
        Self {
            healthy: true,
            locked: false,
            reason: None,
            message: None,
            cli_recovery_hint: None,
        }
    }

    fn locked(reason: &str, message: impl Into<String>) -> Self {
        Self {
            healthy: false,
            locked: true,
            reason: Some(reason.to_owned()),
            message: Some(message.into()),
            cli_recovery_hint: Some(
                "Inspect the instance state directory and live resources, archive any corrupt v2-operations.json, and run native product recovery before resuming mutations.".into(),
            ),
        }
    }
}

/// Holds ephemeral plans, one-time delivery slots, and durable sanitized
/// committed operation records with idempotency guarantees.
pub struct OperationCoordinator {
    root: PathBuf,
    plans: BTreeMap<String, StoredPlan>,
    deliveries: BTreeMap<String, DeliverySlot>,
    ephemeral_deliveries: BTreeMap<String, DeliverySlot>,
    consumed_ephemeral: VecDeque<String>,
    operations: Vec<OperationRecord>,
    by_idempotency: BTreeMap<String, String>,
    journal: JournalStatus,
}

pub struct CommitOutcome {
    pub state: OperationState,
    pub revision_after: String,
    pub summary: Option<Value>,
    pub error: Option<ErrorBody>,
    pub delivery: Option<(String, Value, String)>,
}

impl OperationCoordinator {
    pub fn open(root: &Path) -> Self {
        let path = root.join(OPERATIONS_FILE);
        let marker = root.join(OPERATIONS_INIT_MARKER);
        match fs::symlink_metadata(&path) {
            Ok(_) => {
                // Existing journal path: fail closed on symlink, wrong permissions,
                // unreadable file, oversized file, malformed JSON, or schema mismatch.
                // Never overwrite or clear the existing file on failure.
                let file = match private::open(&path) {
                    Ok(f) => f,
                    Err(_) => {
                        return Self::locked_instance(
                            root,
                            Vec::new(),
                            "journal_unreadable",
                            "operation journal is unreadable or fails private ownership/mode checks; writes are locked and original file was preserved",
                        );
                    }
                };
                let len = match file.metadata() {
                    Ok(m) => m.len(),
                    Err(_) => {
                        return Self::locked_instance(
                            root,
                            Vec::new(),
                            "journal_unreadable",
                            "operation journal metadata could not be inspected; writes are locked and original file was preserved",
                        );
                    }
                };
                if len > MAX_JOURNAL_BYTES {
                    return Self::locked_instance(
                        root,
                        Vec::new(),
                        "journal_corrupt",
                        "operation journal exceeds maximum safe size; writes are locked and original file was preserved",
                    );
                }
                let mut bytes = Vec::with_capacity(len as usize);
                if file
                    .take(MAX_JOURNAL_BYTES + 1)
                    .read_to_end(&mut bytes)
                    .is_err()
                    || (bytes.len() as u64) > MAX_JOURNAL_BYTES
                {
                    return Self::locked_instance(
                        root,
                        Vec::new(),
                        "journal_unreadable",
                        "operation journal could not be read safely; writes are locked and original file was preserved",
                    );
                }
                let mut persisted = match serde_json::from_slice::<PersistedOperations>(&bytes) {
                    Ok(p) => p,
                    Err(_) => {
                        return Self::locked_instance(
                            root,
                            Vec::new(),
                            "journal_corrupt",
                            "operation journal is malformed or truncated; writes are locked and original file was preserved",
                        );
                    }
                };
                if persisted.schema_version != JOURNAL_SCHEMA_VERSION {
                    return Self::locked_instance(
                        root,
                        Vec::new(),
                        "journal_incompatible_schema",
                        "operation journal schema version is incompatible with this binary; writes are locked and original file was preserved",
                    );
                }
                let mut recovered = false;
                let recovered_at = now_utc();
                for op in &mut persisted.operations {
                    if op.state == OperationState::Running {
                        op.state = OperationState::OutcomeUnknown;
                        op.updated_at = recovered_at.clone();
                        op.has_delivery = false;
                        op.error = Some(ErrorBody::new(
                            ErrorCode::OutcomeUnknown,
                            "service stopped before commit outcome was recorded; inspect live state before retrying",
                        ));
                        recovered = true;
                    }
                }
                let mut by_idempotency = BTreeMap::new();
                for op in &persisted.operations {
                    by_idempotency.insert(op.idempotency_key.clone(), op.operation_id.clone());
                }
                let mut coord = Self {
                    root: root.to_owned(),
                    plans: BTreeMap::new(),
                    deliveries: BTreeMap::new(),
                    ephemeral_deliveries: BTreeMap::new(),
                    consumed_ephemeral: VecDeque::new(),
                    operations: persisted.operations,
                    by_idempotency,
                    journal: JournalStatus::ok(),
                };
                if recovered && coord.persist_slice(&coord.operations).is_err() {
                    coord.journal = JournalStatus::locked(
                        "journal_recovery_persist_failed",
                        "recovered in-flight running operations could not be persisted to disk; writes are locked and original file was preserved",
                    );
                    return coord;
                }
                if fs::symlink_metadata(&marker).is_err()
                    && private::atomic(&marker, b"schema_version=1\n", 0o600).is_err()
                {
                    coord.journal = JournalStatus::locked(
                        "journal_init_failed",
                        "operation journal initialization marker could not be persisted; writes are locked",
                    );
                }
                coord
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                // Only allow creating an empty journal when no initialization marker exists.
                match fs::symlink_metadata(&marker) {
                    Ok(_) => Self::locked_instance(
                        root,
                        Vec::new(),
                        "journal_missing_after_init",
                        "operation journal is missing on an already-initialized instance; writes are locked to prevent idempotency loss",
                    ),
                    Err(m_err) if m_err.kind() == std::io::ErrorKind::NotFound => {
                        let mut coord = Self {
                            root: root.to_owned(),
                            plans: BTreeMap::new(),
                            deliveries: BTreeMap::new(),
                            ephemeral_deliveries: BTreeMap::new(),
                            consumed_ephemeral: VecDeque::new(),
                            operations: Vec::new(),
                            by_idempotency: BTreeMap::new(),
                            journal: JournalStatus::ok(),
                        };
                        if coord.persist_slice(&[]).is_err()
                            || private::atomic(&marker, b"schema_version=1\n", 0o600).is_err()
                        {
                            coord.journal = JournalStatus::locked(
                                "journal_init_failed",
                                "initial operation journal could not be created durably; writes are locked",
                            );
                        }
                        coord
                    }
                    Err(_) => Self::locked_instance(
                        root,
                        Vec::new(),
                        "journal_unreadable",
                        "operation journal initialization marker could not be inspected; writes are locked",
                    ),
                }
            }
            Err(_) => Self::locked_instance(
                root,
                Vec::new(),
                "journal_unreadable",
                "operation journal directory could not be inspected; writes are locked",
            ),
        }
    }

    fn locked_instance(
        root: &Path,
        operations: Vec<OperationRecord>,
        reason: &str,
        message: &str,
    ) -> Self {
        let mut by_idempotency = BTreeMap::new();
        for op in &operations {
            by_idempotency.insert(op.idempotency_key.clone(), op.operation_id.clone());
        }
        Self {
            root: root.to_owned(),
            plans: BTreeMap::new(),
            deliveries: BTreeMap::new(),
            ephemeral_deliveries: BTreeMap::new(),
            consumed_ephemeral: VecDeque::new(),
            operations,
            by_idempotency,
            journal: JournalStatus::locked(reason, message),
        }
    }

    /// Returns sanitized journal health and write-lock diagnostics for read-only inspection.
    pub fn journal_status(&self) -> JournalStatus {
        self.journal.clone()
    }

    /// Returns true when the journal is fail-closed write-locked.
    pub fn is_locked(&self) -> bool {
        self.journal.locked
    }

    fn ensure_unlocked(&self) -> Result<(), ErrorBody> {
        if self.journal.locked {
            let reason = self.journal.reason.as_deref().unwrap_or("journal_locked");
            return Err(ErrorBody::new(
                ErrorCode::Unavailable,
                format!(
                    "operation journal is write-locked ({reason}); inspect diagnostics and run native CLI recovery before mutating state"
                ),
            ));
        }
        Ok(())
    }

    /// Bounded native CLI recovery helper (never exposed as a Local Admin v2 write action).
    /// Archives any existing corrupt/incompatible journal file before initializing a clean empty journal.
    pub fn recover_journal(
        root: &Path,
        archive_existing: bool,
    ) -> Result<Option<PathBuf>, ErrorBody> {
        let path = root.join(OPERATIONS_FILE);
        let marker = root.join(OPERATIONS_INIT_MARKER);
        let mut archived = None;
        if fs::symlink_metadata(&path).is_ok() {
            if archive_existing {
                let ts = now_unix();
                let seq = ID_SEQ.fetch_add(1, Ordering::Relaxed);
                let backup = root.join(format!("{OPERATIONS_FILE}.corrupt.{ts}.{seq}"));
                fs::rename(&path, &backup).map_err(|_| {
                    ErrorBody::new(
                        ErrorCode::Unavailable,
                        "failed to archive existing operation journal during native recovery",
                    )
                })?;
                if let Ok(dir) = fs::File::open(root) {
                    let _ = dir.sync_all();
                }
                archived = Some(backup);
            } else {
                fs::remove_file(&path).map_err(|_| {
                    ErrorBody::new(
                        ErrorCode::Unavailable,
                        "failed to remove corrupt operation journal during native recovery",
                    )
                })?;
            }
        }
        let data = serde_json::to_vec_pretty(&PersistedOperations::default()).map_err(|_| {
            ErrorBody::new(
                ErrorCode::Unavailable,
                "failed to encode fresh operation journal",
            )
        })?;
        private::atomic(&path, &data, 0o600).map_err(|_| {
            ErrorBody::new(
                ErrorCode::Unavailable,
                "failed to write fresh operation journal",
            )
        })?;
        private::atomic(&marker, b"schema_version=1\n", 0o600).map_err(|_| {
            ErrorBody::new(
                ErrorCode::Unavailable,
                "failed to write operation journal initialization marker",
            )
        })?;
        Ok(archived)
    }

    fn persist_slice(&self, operations: &[OperationRecord]) -> Result<(), ErrorBody> {
        let data = serde_json::to_vec_pretty(&PersistedOperations {
            schema_version: JOURNAL_SCHEMA_VERSION,
            operations: operations.to_vec(),
        })
        .map_err(|_| {
            ErrorBody::new(ErrorCode::Unavailable, "failed to encode operation journal")
        })?;
        private::atomic(&self.root.join(OPERATIONS_FILE), &data, 0o600).map_err(|_| {
            ErrorBody::new(ErrorCode::Unavailable, "failed to write operation journal")
        })
    }

    fn rebuild_idempotency_index(&mut self) {
        self.by_idempotency.clear();
        for op in &self.operations {
            self.by_idempotency
                .insert(op.idempotency_key.clone(), op.operation_id.clone());
        }
    }

    fn record_consumed_ephemeral(&mut self, id: String) {
        if self
            .consumed_ephemeral
            .iter()
            .any(|existing| existing == &id)
        {
            return;
        }
        if self.consumed_ephemeral.len() >= MAX_CONSUMED_EPHEMERAL_IDS {
            self.consumed_ephemeral.pop_front();
        }
        self.consumed_ephemeral.push_back(id);
    }

    fn prune(&mut self, now_unix: i64) {
        self.plans
            .retain(|_, p| !p.consumed && p.expires_unix > now_unix);
        self.deliveries.retain(|_, d| d.expires_unix > now_unix);
        let expired_ephemeral: Vec<String> = self
            .ephemeral_deliveries
            .iter()
            .filter(|(_, d)| d.expires_unix <= now_unix)
            .map(|(k, _)| k.clone())
            .collect();
        for id in expired_ephemeral {
            self.ephemeral_deliveries.remove(&id);
            self.record_consumed_ephemeral(id);
        }
    }

    pub fn create_plan(
        &mut self,
        params: &PlanParams,
        current_revision: &str,
        current_digest: Option<&str>,
        impact: PlanImpact,
        now_unix: i64,
    ) -> Result<PlanResult, ErrorBody> {
        self.ensure_unlocked()?;
        params.validate()?;
        self.prune(now_unix);
        if let Some(req_rev) = &params.if_revision
            && req_rev != current_revision
        {
            return Err(ErrorBody::new(
                ErrorCode::RevisionConflict,
                "instance state revision changed; refresh and plan again",
            ));
        }
        if let (Some(req_dig), Some(cur_dig)) = (&params.if_digest, current_digest)
            && req_dig != cur_dig
        {
            return Err(ErrorBody::new(
                ErrorCode::RevisionConflict,
                "resource digest changed; refresh and plan again",
            ));
        }
        if self.plans.len() >= MAX_PENDING_PLANS
            && let Some(oldest) = self
                .plans
                .iter()
                .min_by_key(|(_, p)| p.expires_unix)
                .map(|(k, _)| k.clone())
        {
            self.plans.remove(&oldest);
        }
        let plan_id = generate_id("pln");
        let payload_digest = payload_digest(
            params.action,
            params.resource_id.as_deref(),
            &params.payload,
        );
        let expires_unix = now_unix.saturating_add(DEFAULT_PLAN_TTL_SECS);
        let expires_at = crate::local_admin::utc(expires_unix)
            .ok_or_else(|| ErrorBody::new(ErrorCode::Unavailable, "clock out of range"))?;
        let confirmation_required = true;
        let expected_digest = params
            .if_digest
            .clone()
            .or_else(|| current_digest.map(ToOwned::to_owned));
        self.plans.insert(
            plan_id.clone(),
            StoredPlan {
                plan_id: plan_id.clone(),
                actor_id: params.actor_id.clone(),
                session_id: params.session_id.clone(),
                action: params.action,
                resource_id: params.resource_id.clone(),
                idempotency_key: params.idempotency_key.clone(),
                expected_revision: current_revision.to_owned(),
                expected_digest: expected_digest.clone(),
                payload_digest: payload_digest.clone(),
                payload: params.payload.clone(),
                expires_unix,
                confirmation_required,
                consumed: false,
            },
        );
        Ok(PlanResult {
            plan_id,
            action: params.action,
            resource_id: params.resource_id.clone(),
            expected_revision: current_revision.to_owned(),
            expected_digest,
            payload_digest,
            expires_at,
            confirmation_required,
            high_risk: params.action.is_high_risk(),
            impact,
        })
    }

    /// Validates a commit request, handles durable idempotency replay, persists
    /// a write-ahead `running` intent before any domain mutation, and consumes
    /// the plan atomically before the caller applies the domain write.
    pub fn prepare_commit(
        &mut self,
        params: &CommitParams,
        current_revision: &str,
        current_digest: Option<&str>,
        now_unix: i64,
    ) -> Result<CommitReady, ErrorBody> {
        self.ensure_unlocked()?;
        if !valid_id(&params.actor_id, 64)
            || !valid_id(&params.session_id, 64)
            || !valid_id(&params.plan_id, 64)
            || !valid_id(&params.idempotency_key, 96)
        {
            return Err(ErrorBody::new(
                ErrorCode::ValidationFailed,
                "invalid commit identifiers",
            ));
        }
        if let Some(existing_id) = self.by_idempotency.get(&params.idempotency_key)
            && let Some(record) = self
                .operations
                .iter()
                .find(|op| op.operation_id == *existing_id)
        {
            if record.actor_id != params.actor_id {
                return Err(ErrorBody::new(
                    ErrorCode::Forbidden,
                    "idempotency key belongs to another actor",
                ));
            }
            if record.state == OperationState::Running {
                return Err(ErrorBody::new(
                    ErrorCode::RateLimited,
                    "operation is currently running; inspect operations.get before retrying",
                ));
            }
            return Ok(CommitReady::Replay(record.clone()));
        }
        let Some(plan) = self.plans.get(&params.plan_id) else {
            if self
                .operations
                .iter()
                .any(|op| op.plan_id == params.plan_id)
            {
                return Err(ErrorBody::new(
                    ErrorCode::PlanConsumed,
                    "operation plan was already consumed",
                ));
            }
            return Err(ErrorBody::new(
                ErrorCode::NotFound,
                "unknown or evicted operation plan",
            ));
        };
        if plan.consumed {
            return Err(ErrorBody::new(
                ErrorCode::PlanConsumed,
                "operation plan was already consumed",
            ));
        }
        if plan.expires_unix <= now_unix {
            return Err(ErrorBody::new(
                ErrorCode::PlanExpired,
                "operation plan expired; create a new plan",
            ));
        }
        if plan.actor_id != params.actor_id
            || plan.session_id != params.session_id
            || plan.idempotency_key != params.idempotency_key
        {
            return Err(ErrorBody::new(
                ErrorCode::PlanMismatch,
                "commit does not match plan actor, session, or idempotency key",
            ));
        }
        if plan.confirmation_required && !params.confirm {
            return Err(ErrorBody::new(
                ErrorCode::ValidationFailed,
                "explicit operator confirmation is required",
            ));
        }
        if let Some(req_rev) = &params.expected_revision
            && req_rev != &plan.expected_revision
        {
            return Err(ErrorBody::new(
                ErrorCode::PlanMismatch,
                "expected_revision does not match planned revision",
            ));
        }
        if current_revision != plan.expected_revision {
            return Err(ErrorBody::new(
                ErrorCode::RevisionConflict,
                "instance state changed after planning; refresh and create a new plan",
            ));
        }
        if let (Some(exp_dig), Some(cur_dig)) = (&plan.expected_digest, current_digest)
            && exp_dig != cur_dig
        {
            return Err(ErrorBody::new(
                ErrorCode::RevisionConflict,
                "resource digest changed after planning; refresh and create a new plan",
            ));
        }
        if let (Some(req_dig), Some(exp_dig)) = (&params.expected_digest, &plan.expected_digest)
            && req_dig != exp_dig
        {
            return Err(ErrorBody::new(
                ErrorCode::PlanMismatch,
                "expected_digest does not match planned digest",
            ));
        }
        let check_digest = payload_digest(plan.action, plan.resource_id.as_deref(), &plan.payload);
        if check_digest != plan.payload_digest {
            return Err(ErrorBody::new(
                ErrorCode::PlanMismatch,
                "planned payload digest mismatch",
            ));
        }
        let now_str = crate::local_admin::utc(now_unix)
            .ok_or_else(|| ErrorBody::new(ErrorCode::Unavailable, "clock out of range"))?;
        let ticket = CommitTicket {
            operation_id: generate_id("op"),
            plan_id: plan.plan_id.clone(),
            actor_id: plan.actor_id.clone(),
            session_id: plan.session_id.clone(),
            idempotency_key: plan.idempotency_key.clone(),
            action: plan.action,
            resource_id: plan.resource_id.clone(),
            revision_before: plan.expected_revision.clone(),
            payload: plan.payload.clone(),
        };
        let running_record = OperationRecord {
            operation_id: ticket.operation_id.clone(),
            plan_id: ticket.plan_id.clone(),
            idempotency_key: ticket.idempotency_key.clone(),
            actor_id: ticket.actor_id.clone(),
            action: ticket.action,
            resource_id: ticket.resource_id.clone(),
            state: OperationState::Running,
            created_at: now_str.clone(),
            updated_at: now_str,
            revision_before: ticket.revision_before.clone(),
            revision_after: ticket.revision_before.clone(),
            has_delivery: false,
            summary: None,
            error: None,
        };
        let mut next_ops = self.operations.clone();
        next_ops.push(running_record);
        if next_ops.len() > MAX_OPERATIONS_HISTORY {
            let overflow = next_ops.len() - MAX_OPERATIONS_HISTORY;
            next_ops.drain(0..overflow);
        }
        // Durably write intent BEFORE any domain mutation is allowed to run.
        // If persistence fails here, nothing in memory or domain state has changed.
        self.persist_slice(&next_ops).map_err(|_| {
            ErrorBody::new(
                ErrorCode::Unavailable,
                "failed to persist commit intent before execution",
            )
        })?;
        self.operations = next_ops;
        self.rebuild_idempotency_index();
        if let Some(stored) = self.plans.get_mut(&params.plan_id) {
            stored.consumed = true;
            scrub_json_value(&mut stored.payload);
        }
        Ok(CommitReady::Execute(ticket))
    }

    pub fn record_outcome(
        &mut self,
        ticket: &CommitTicket,
        outcome: CommitOutcome,
        now_unix: i64,
    ) -> Result<OperationRecord, ErrorBody> {
        self.record_outcome_with_binding(ticket, outcome, None, now_unix)
    }

    pub fn record_outcome_with_binding(
        &mut self,
        ticket: &CommitTicket,
        outcome: CommitOutcome,
        binding: Option<DeliveryBinding>,
        now_unix: i64,
    ) -> Result<OperationRecord, ErrorBody> {
        let now_str = crate::local_admin::utc(now_unix)
            .ok_or_else(|| ErrorBody::new(ErrorCode::Unavailable, "clock out of range"))?;
        let has_delivery = outcome.delivery.is_some();
        let created_at = self
            .operations
            .iter()
            .rev()
            .find(|op| op.operation_id == ticket.operation_id)
            .map(|op| op.created_at.clone())
            .unwrap_or_else(|| now_str.clone());
        let record = OperationRecord {
            operation_id: ticket.operation_id.clone(),
            plan_id: ticket.plan_id.clone(),
            idempotency_key: ticket.idempotency_key.clone(),
            actor_id: ticket.actor_id.clone(),
            action: ticket.action,
            resource_id: ticket.resource_id.clone(),
            state: outcome.state,
            created_at,
            updated_at: now_str.clone(),
            revision_before: ticket.revision_before.clone(),
            revision_after: outcome.revision_after.clone(),
            has_delivery,
            summary: outcome.summary,
            error: outcome.error,
        };
        let mut next_ops = self.operations.clone();
        if let Some(existing) = next_ops
            .iter_mut()
            .rev()
            .find(|op| op.operation_id == ticket.operation_id)
        {
            *existing = record.clone();
        } else {
            next_ops.push(record.clone());
            if next_ops.len() > MAX_OPERATIONS_HISTORY {
                let overflow = next_ops.len() - MAX_OPERATIONS_HISTORY;
                next_ops.drain(0..overflow);
            }
        }
        if self.persist_slice(&next_ops).is_err() {
            let unknown_err = ErrorBody::new(
                ErrorCode::OutcomeUnknown,
                "commit executed but outcome journal failed to persist; inspect live state before retrying",
            );
            if let Some(existing) = self
                .operations
                .iter_mut()
                .rev()
                .find(|op| op.operation_id == ticket.operation_id)
            {
                existing.state = OperationState::OutcomeUnknown;
                existing.updated_at = now_str;
                existing.revision_after = outcome.revision_after;
                existing.has_delivery = false;
                existing.summary = None;
                existing.error = Some(unknown_err.clone());
            } else {
                let mut fallback = record;
                fallback.state = OperationState::OutcomeUnknown;
                fallback.has_delivery = false;
                fallback.summary = None;
                fallback.error = Some(unknown_err.clone());
                self.operations.push(fallback);
            }
            self.rebuild_idempotency_index();
            self.deliveries.remove(&ticket.operation_id);
            self.journal = JournalStatus::locked(
                "journal_persist_failed",
                "commit executed but final operation journal could not be persisted; writes are locked until inspected and recovered",
            );
            return Err(unknown_err);
        }
        self.operations = next_ops;
        self.rebuild_idempotency_index();
        if let Some((kind, content, notice)) = outcome.delivery {
            self.prune(now_unix);
            if self.deliveries.len() >= MAX_DELIVERY_SLOTS
                && let Some(oldest) = self
                    .deliveries
                    .iter()
                    .min_by_key(|(_, d)| d.expires_unix)
                    .map(|(k, _)| k.clone())
            {
                self.deliveries.remove(&oldest);
            }
            let expires_unix = now_unix.saturating_add(DEFAULT_DELIVERY_TTL_SECS);
            let expires_at = crate::local_admin::utc(expires_unix)
                .ok_or_else(|| ErrorBody::new(ErrorCode::Unavailable, "clock out of range"))?;
            self.deliveries.insert(
                ticket.operation_id.clone(),
                DeliverySlot {
                    actor_id: ticket.actor_id.clone(),
                    session_id: ticket.session_id.clone(),
                    expires_unix,
                    binding,
                    payload: DeliveryPayload {
                        kind,
                        content,
                        notice,
                        expires_at,
                        one_time: true,
                    },
                },
            );
        }
        Ok(record)
    }

    /// Registers a short-lived (<= 60s) ephemeral single-consume delivery slot
    /// outside the durable operation journal so repeatable reveals never mutate
    /// business revision or persist secrets.
    #[allow(clippy::too_many_arguments)]
    pub fn register_ephemeral_delivery(
        &mut self,
        actor_id: &str,
        session_id: &str,
        kind: String,
        content: Value,
        notice: String,
        binding: Option<DeliveryBinding>,
        ttl_secs: i64,
        now_unix: i64,
    ) -> Result<EphemeralDeliveryTicket, ErrorBody> {
        if !valid_id(actor_id, 64) || !valid_id(session_id, 64) {
            return Err(ErrorBody::new(
                ErrorCode::ValidationFailed,
                "invalid delivery actor or session identifier",
            ));
        }
        self.prune(now_unix);
        if self.ephemeral_deliveries.len() >= MAX_EPHEMERAL_DELIVERY_SLOTS
            && let Some(oldest) = self
                .ephemeral_deliveries
                .iter()
                .min_by_key(|(_, d)| d.expires_unix)
                .map(|(k, _)| k.clone())
        {
            self.ephemeral_deliveries.remove(&oldest);
            self.record_consumed_ephemeral(oldest);
        }
        let bounded_ttl = ttl_secs.clamp(1, DEFAULT_EPHEMERAL_DELIVERY_TTL_SECS);
        let expires_unix = now_unix.saturating_add(bounded_ttl);
        let expires_at = crate::local_admin::utc(expires_unix)
            .ok_or_else(|| ErrorBody::new(ErrorCode::Unavailable, "clock out of range"))?;
        let delivery_id = generate_id("dlv");
        self.ephemeral_deliveries.insert(
            delivery_id.clone(),
            DeliverySlot {
                actor_id: actor_id.to_owned(),
                session_id: session_id.to_owned(),
                expires_unix,
                binding,
                payload: DeliveryPayload {
                    kind,
                    content,
                    notice,
                    expires_at: expires_at.clone(),
                    one_time: true,
                },
            },
        );
        Ok(EphemeralDeliveryTicket {
            delivery_id,
            expires_at,
            one_time: true,
        })
    }

    pub fn consume_delivery(
        &mut self,
        params: &DeliveryParams,
        now_unix: i64,
    ) -> Result<DeliveryPayload, ErrorBody> {
        self.consume_delivery_checked(params, now_unix, |_| Ok(()))
    }

    pub fn consume_delivery_checked<F>(
        &mut self,
        params: &DeliveryParams,
        now_unix: i64,
        validate: F,
    ) -> Result<DeliveryPayload, ErrorBody>
    where
        F: FnOnce(Option<&DeliveryBinding>) -> Result<(), ErrorBody>,
    {
        if !valid_id(&params.actor_id, 64)
            || !valid_id(&params.session_id, 64)
            || !valid_id(&params.operation_id, 64)
        {
            return Err(ErrorBody::new(
                ErrorCode::ValidationFailed,
                "invalid delivery request identifiers",
            ));
        }
        let is_ephemeral = self.ephemeral_deliveries.contains_key(&params.operation_id);
        let slot_ref = if is_ephemeral {
            self.ephemeral_deliveries.get(&params.operation_id)
        } else {
            self.deliveries.get(&params.operation_id)
        };
        let Some(slot) = slot_ref else {
            if self
                .consumed_ephemeral
                .iter()
                .any(|id| id == &params.operation_id)
                || self
                    .operations
                    .iter()
                    .any(|op| op.operation_id == params.operation_id && op.has_delivery)
            {
                return Err(ErrorBody::new(
                    ErrorCode::PlanConsumed,
                    "one-time delivery already consumed or expired; run an explicit operation to issue new material",
                ));
            }
            return Err(ErrorBody::new(
                ErrorCode::NotFound,
                "no delivery available for this operation",
            ));
        };
        if slot.actor_id != params.actor_id || slot.session_id != params.session_id {
            return Err(ErrorBody::new(
                ErrorCode::Forbidden,
                "delivery is bound to the originating actor session",
            ));
        }
        if slot.expires_unix <= now_unix {
            if is_ephemeral {
                self.ephemeral_deliveries.remove(&params.operation_id);
                self.record_consumed_ephemeral(params.operation_id.clone());
            } else {
                self.deliveries.remove(&params.operation_id);
            }
            return Err(ErrorBody::new(
                ErrorCode::PlanExpired,
                "one-time delivery expired; run an explicit operation to issue new material",
            ));
        }
        if let Err(err) = validate(slot.binding.as_ref()) {
            if is_ephemeral {
                self.ephemeral_deliveries.remove(&params.operation_id);
                self.record_consumed_ephemeral(params.operation_id.clone());
            } else {
                self.deliveries.remove(&params.operation_id);
            }
            return Err(err);
        }
        let mut slot = if is_ephemeral {
            let removed = self
                .ephemeral_deliveries
                .remove(&params.operation_id)
                .expect("ephemeral slot verified present");
            self.record_consumed_ephemeral(params.operation_id.clone());
            removed
        } else {
            self.deliveries
                .remove(&params.operation_id)
                .expect("slot verified present")
        };
        let payload = DeliveryPayload {
            kind: std::mem::take(&mut slot.payload.kind),
            content: std::mem::replace(&mut slot.payload.content, Value::Null),
            notice: std::mem::take(&mut slot.payload.notice),
            expires_at: std::mem::take(&mut slot.payload.expires_at),
            one_time: slot.payload.one_time,
        };
        Ok(payload)
    }

    pub fn get_operation(&self, id: &str) -> Option<&OperationRecord> {
        self.operations
            .iter()
            .rev()
            .find(|op| op.operation_id == id)
    }

    pub fn list_operations(&self) -> Vec<OperationRecord> {
        let mut items = self.operations.clone();
        items.reverse();
        items
    }
}

#[derive(Debug)]
pub enum CommitReady {
    Replay(OperationRecord),
    Execute(CommitTicket),
}

pub struct CommitTicket {
    pub operation_id: String,
    pub plan_id: String,
    pub actor_id: String,
    pub session_id: String,
    pub idempotency_key: String,
    pub action: Action,
    pub resource_id: Option<String>,
    pub revision_before: String,
    pub payload: Value,
}

impl fmt::Debug for CommitTicket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CommitTicket")
            .field("operation_id", &self.operation_id)
            .field("plan_id", &self.plan_id)
            .field("actor_id", &self.actor_id)
            .field("session_id", &self.session_id)
            .field("idempotency_key", &self.idempotency_key)
            .field("action", &self.action)
            .field("resource_id", &self.resource_id)
            .field("revision_before", &self.revision_before)
            .field("payload", &"[redacted]")
            .finish()
    }
}

impl Drop for CommitTicket {
    fn drop(&mut self) {
        scrub_json_value(&mut self.payload);
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRequest {
    request_id: String,
    version: u16,
    product: Product,
    instance_id: String,
    method: String,
    #[serde(default = "empty_object")]
    params: Value,
}

pub fn decode_request(bytes: &[u8]) -> Result<Request, ErrorBody> {
    if bytes.len() > MAX_REQUEST_BYTES {
        return Err(ErrorBody::new(
            ErrorCode::TooLarge,
            "v2 request exceeds 64 KiB limit",
        ));
    }
    reject_duplicate_keys(bytes)?;
    let raw: RawRequest = serde_json::from_slice(bytes)
        .map_err(|_| ErrorBody::new(ErrorCode::InvalidRequest, "malformed v2 request frame"))?;
    if raw.version != VERSION {
        return Err(ErrorBody::new(
            ErrorCode::NotSupported,
            "requested local admin version is not supported",
        ));
    }
    let method: Method = serde_json::from_value(Value::String(raw.method)).map_err(|_| {
        ErrorBody::new(
            ErrorCode::NotSupported,
            "requested local admin v2 method is not supported",
        )
    })?;
    let request = Request {
        request_id: raw.request_id,
        version: raw.version,
        product: raw.product,
        instance_id: raw.instance_id,
        method,
        params: raw.params,
    };
    request.validate()?;
    Ok(request)
}

/// Reject duplicate object keys recursively so parsers cannot disagree on values.
pub fn reject_duplicate_keys(bytes: &[u8]) -> Result<(), ErrorBody> {
    struct UniqueCheck;

    impl<'de> serde::de::DeserializeSeed<'de> for UniqueCheck {
        type Value = ();
        fn deserialize<D: serde::Deserializer<'de>>(
            self,
            deserializer: D,
        ) -> Result<Self::Value, D::Error> {
            deserializer.deserialize_any(self)
        }
    }

    impl<'de> serde::de::Visitor<'de> for UniqueCheck {
        type Value = ();

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a JSON value without duplicate object keys")
        }

        fn visit_bool<E>(self, _: bool) -> Result<(), E> {
            Ok(())
        }
        fn visit_i64<E>(self, _: i64) -> Result<(), E> {
            Ok(())
        }
        fn visit_u64<E>(self, _: u64) -> Result<(), E> {
            Ok(())
        }
        fn visit_f64<E>(self, _: f64) -> Result<(), E> {
            Ok(())
        }
        fn visit_str<E>(self, _: &str) -> Result<(), E> {
            Ok(())
        }
        fn visit_unit<E>(self) -> Result<(), E> {
            Ok(())
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
            while seq.next_element_seed(UniqueCheck)?.is_some() {}
            Ok(())
        }
        fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
            let mut seen = BTreeSet::new();
            while let Some(key) = map.next_key::<String>()? {
                if !seen.insert(key) {
                    return Err(serde::de::Error::custom("duplicate key"));
                }
                map.next_value_seed(UniqueCheck)?;
            }
            Ok(())
        }
    }

    let mut de = serde_json::Deserializer::from_slice(bytes);
    serde::de::DeserializeSeed::deserialize(UniqueCheck, &mut de)
        .map_err(|_| ErrorBody::new(ErrorCode::InvalidRequest, "invalid JSON or duplicate key"))?;
    de.end()
        .map_err(|_| ErrorBody::new(ErrorCode::InvalidRequest, "trailing bytes in JSON frame"))
}

pub fn now_unix() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}

pub fn now_utc() -> String {
    crate::local_admin::utc(now_unix()).unwrap_or_else(|| "1970-01-01T00:00:00Z".into())
}

pub fn revision_hash(parts: &[&[u8]]) -> String {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update((part.len() as u64).to_be_bytes());
        hasher.update(part);
    }
    let digest = hex::encode(hasher.finalize());
    format!("rev:{}", &digest[..24])
}

pub fn payload_digest(action: Action, resource_id: Option<&str>, payload: &Value) -> String {
    let canonical = canonical_json(payload);
    let mut hasher = Sha256::new();
    hasher.update(action.as_str().as_bytes());
    hasher.update(b"\0");
    if let Some(res) = resource_id {
        hasher.update(res.as_bytes());
    }
    hasher.update(b"\0");
    hasher.update(canonical.as_bytes());
    hex::encode(hasher.finalize())
}

fn canonical_json(value: &Value) -> String {
    match value {
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by_key(|(k, _)| *k);
            let mut out = String::from("{");
            for (i, (k, v)) in entries.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(k).unwrap_or_default());
                out.push(':');
                out.push_str(&canonical_json(v));
            }
            out.push('}');
            out
        }
        Value::Array(items) => {
            let mut out = String::from("[");
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&canonical_json(item));
            }
            out.push(']');
            out
        }
        other => serde_json::to_string(other).unwrap_or_default(),
    }
}

pub fn generate_id(prefix: &str) -> String {
    let mut random = [0u8; 16];
    if let Ok(mut f) = fs::File::open("/dev/urandom")
        && f.read_exact(&mut random).is_ok()
    {
        return format!("{prefix}_{}", hex::encode(random));
    }
    let seq = ID_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut hasher = Sha256::new();
    hasher.update(now_unix().to_be_bytes());
    hasher.update(std::process::id().to_be_bytes());
    hasher.update(seq.to_be_bytes());
    let hexed = hex::encode(hasher.finalize());
    format!("{prefix}_{}", &hexed[..32])
}

pub fn valid_id(value: &str, max: usize) -> bool {
    (1..=max).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.:".contains(&b))
}

pub fn is_uuid(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    bytes.iter().enumerate().all(|(i, b)| match i {
        8 | 13 | 18 | 23 => *b == b'-',
        _ => b.is_ascii_hexdigit(),
    })
}

/// Strip file paths, URIs, bearer-looking strings, or multiline stack traces
/// from error summaries before crossing the local admin boundary.
pub fn sanitize_message(raw: &str) -> String {
    let first_line = raw.lines().next().unwrap_or("operation failed").trim();
    let mut cleaned = String::with_capacity(first_line.len().min(200));
    let is_sensitive = |raw_piece: &str| -> bool {
        let stripped = raw_piece.trim_matches(|c: char| {
            matches!(
                c,
                '"' | '\'' | ',' | ';' | ':' | '(' | ')' | '[' | ']' | '{' | '}' | '<' | '>' | '.'
            )
        });
        let looks_high_entropy = stripped.len() >= 40
            && (stripped.bytes().all(|b| b.is_ascii_hexdigit())
                || (stripped.bytes().all(|b| {
                    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_')
                }) && stripped.bytes().any(|b| b.is_ascii_digit())
                    && stripped.bytes().any(|b| b.is_ascii_alphabetic())));
        stripped.starts_with('/')
            || stripped.contains("/s/")
            || stripped.contains("://")
            || stripped.starts_with("ftlnav-invite")
            || looks_high_entropy
    };
    for token in first_line.split_whitespace() {
        if !cleaned.is_empty() {
            cleaned.push(' ');
        }
        let eq_value_sensitive = token
            .split_once('=')
            .is_some_and(|(_, rhs)| is_sensitive(rhs));
        if is_sensitive(token) || eq_value_sensitive {
            cleaned.push_str("[redacted]");
        } else {
            cleaned.push_str(token);
        }
        if cleaned.len() >= 200 {
            cleaned.truncate(200);
            break;
        }
    }
    if cleaned.is_empty() {
        "operation failed".into()
    } else {
        cleaned
    }
}

#[cfg(test)]
mod tests_008d {
    use super::*;
    use serde_json::json;

    #[test]
    fn live_flows_and_client_routing_methods_and_caps_are_backward_compatible() {
        let method: Method = serde_json::from_str("\"telemetry.live_flows\"").unwrap();
        assert_eq!(method, Method::TelemetryLiveFlows);
        assert_eq!(method.as_str(), "telemetry.live_flows");
        assert_eq!(
            Method::TelemetryLiveFlowsTouchLease.as_str(),
            "telemetry.live_flows.touch_lease"
        );
        assert_eq!(
            Method::TelemetryLiveFlowsConfigure.as_str(),
            "telemetry.live_flows.configure"
        );

        let legacy_caps: CapabilitiesResult = serde_json::from_value(json!({
            "api_versions": [1, 2],
            "schema_version": 1,
            "product": "outpost",
            "instance_id": "00000000-0000-0000-0000-000000000001",
            "name": "legacy-o1",
            "product_version": "0.1.0-rc.11",
            "read_methods": ["capabilities", "status"],
            "write_actions": [],
            "controlled_cli_only": [],
            "permissions": ["read"]
        }))
        .unwrap();
        assert!(legacy_caps.live_flows.is_none());
        assert!(legacy_caps.client_routing.is_none());

        let legacy_explain: RulesExplainParams = serde_json::from_value(json!({
            "target": "example.org",
            "policy": "cn-whitelist-v1"
        }))
        .unwrap();
        assert!(legacy_explain.group_selection.is_none());

        let sim_explain: RulesExplainParams = serde_json::from_value(json!({
            "target": "example.org",
            "policy": "cn-whitelist-v1",
            "group_selection": { "final": "DIRECT", "gfw": "PROXY", "cn": "DIRECT" }
        }))
        .unwrap();
        assert_eq!(
            sim_explain
                .group_selection
                .unwrap()
                .get("final")
                .map(String::as_str),
            Some("DIRECT")
        );
    }
}
