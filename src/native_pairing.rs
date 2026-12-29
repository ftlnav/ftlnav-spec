//! Native Client Pairing v1 wire types, canonical JCS signing, and carrier validation.
//!
//! Strictly implements `api/native-pairing-v1.md` and `schemas/native-pairing-v1.json`.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use uuid::Uuid;

pub const NATIVE_PAIRING_VERSION: u8 = 1;
pub const SIGNING_PREFIX: &[u8] = b"ftlnav/native-pairing/v1/";
pub const MAX_CARRIER_BYTES: usize = 2048;
pub const MAX_INVITATION_TTL_SECS: i64 = 600;
pub const MAX_CHALLENGE_TTL_SECS: i64 = 120;
pub const MAX_SESSION_TTL_SECS: i64 = 300;
pub const MAX_PROOF_TTL_SECS: i64 = 60;
pub const MAX_REAPPROVE_WINDOW_SECS: i64 = 86_400;
pub const MAX_SCOPE_ITEMS: usize = 64;
pub const MAX_JSON_SAFE_INT: i64 = 9_007_199_254_740_991;

pub const PAIR_BEGIN_PATH: &str = "/native/v1/pair/begin";
pub const PAIR_FINISH_PATH: &str = "/native/v1/pair/finish";
pub const SESSION_PATH: &str = "/native/v1/session";
pub const CONFIG_PATH: &str = "/native/v1/config";
pub const REPORT_PATH: &str = "/native/v1/report";
pub const SERVICE_PROBES_PATH: &str = "/native/v1/service-probes";
pub const PILOT_PREFS_PATH: &str = "/native/v1/pilot-prefs";
pub const FLEET_SNAPSHOT_PATH: &str = "/native/v1/fleet/snapshot";
pub const FLEET_EXPLAIN_PATH: &str = "/native/v1/fleet/routing-explain";
pub const FLEET_OPERATE_PLAN_PATH: &str = "/native/v1/fleet/operate/plan";
pub const FLEET_OPERATE_COMMIT_PATH: &str = "/native/v1/fleet/operate/commit";
pub const MAX_FLEET_OBSERVE_TTL_SECS: i64 = 30 * 86_400;
pub const MAX_FLEET_OPERATE_TTL_SECS: i64 = 7 * 86_400;

/// Strict allowlist of audited actions permitted via Fleet Commander Level 2 (`fleet.operate`).
/// VPS bootstrap, break-glass recovery, vault key changes, and certificate private key
/// operations are intentionally excluded and MUST remain on server CLI / local Console.
pub const FLEET_OPERATE_ALLOWED_ACTIONS: &[&str] = &[
    "device.create",
    "device.set_enabled",
    "device.revoke",
    "subscription.edit",
    "subscription.rotate_url",
    "subscription.transition",
    "routing.set_default",
    "pilot.device.reapprove",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NativePairingErrorCode {
    InvalidRequest,
    UnsupportedVersion,
    UntrustedHub,
    InvalidProof,
    Forbidden,
    Expired,
    Cancelled,
    Conflict,
    ApprovalRequired,
    Replay,
    Revoked,
    StaleRevision,
    Unavailable,
}

impl NativePairingErrorCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidRequest => "invalid_request",
            Self::UnsupportedVersion => "unsupported_version",
            Self::UntrustedHub => "untrusted_hub",
            Self::InvalidProof => "invalid_proof",
            Self::Forbidden => "forbidden",
            Self::Expired => "expired",
            Self::Cancelled => "cancelled",
            Self::Conflict => "conflict",
            Self::ApprovalRequired => "approval_required",
            Self::Replay => "replay",
            Self::Revoked => "revoked",
            Self::StaleRevision => "stale_revision",
            Self::Unavailable => "unavailable",
        }
    }
}

impl std::fmt::Display for NativePairingErrorCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::error::Error for NativePairingErrorCode {}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HubRef {
    pub id: Uuid,
    pub origin: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopeEntry {
    pub pair_id: Uuid,
    pub grant_id: Uuid,
    pub endpoint_id: Uuid,
}

impl ScopeEntry {
    fn sort_key(&self) -> (String, String, String) {
        (
            self.pair_id.to_string(),
            self.grant_id.to_string(),
            self.endpoint_id.to_string(),
        )
    }
}

impl Ord for ScopeEntry {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.sort_key().cmp(&other.sort_key())
    }
}

impl PartialOrd for ScopeEntry {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceRef {
    pub hub: HubRef,
    pub account_id: Uuid,
    pub device_id: Uuid,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub hub: HubRef,
    pub account_id: Uuid,
    pub invitation_id: Uuid,
    pub request_id: Uuid,
    pub device_key: String,
    pub scope: Vec<ScopeEntry>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InvitationFrame {
    pub version: u8,
    #[serde(rename = "type")]
    pub frame_type: String,
    pub hub: HubRef,
    pub account_id: Uuid,
    pub invitation_id: Uuid,
    pub scope_sha256: String,
    pub issued_at: i64,
    pub expires_at: i64,
    pub secret: String,
    pub signature: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BeginFrame {
    pub version: u8,
    #[serde(rename = "type")]
    pub frame_type: String,
    pub invitation: InvitationFrame,
    pub request_id: Uuid,
    pub device_key: String,
    pub signature: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChallengeFrame {
    pub version: u8,
    #[serde(rename = "type")]
    pub frame_type: String,
    pub binding: Binding,
    pub nonce: String,
    pub expires_at: i64,
    pub comparison_code: String,
    pub signature: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FinishFrame {
    pub version: u8,
    #[serde(rename = "type")]
    pub frame_type: String,
    pub challenge: ChallengeFrame,
    pub signature: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairedFrame {
    pub version: u8,
    #[serde(rename = "type")]
    pub frame_type: String,
    pub device: DeviceRef,
    pub request_id: Uuid,
    pub signature: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionRequestFrame {
    pub version: u8,
    #[serde(rename = "type")]
    pub frame_type: String,
    pub device: DeviceRef,
    pub nonce: String,
    pub expires_at: i64,
    pub signature: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionFrame {
    pub version: u8,
    #[serde(rename = "type")]
    pub frame_type: String,
    pub device: DeviceRef,
    pub nonce: String,
    pub session_id: Uuid,
    pub scope: Vec<ScopeEntry>,
    pub expires_at: i64,
    pub reapprove_at: i64,
    pub signature: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadConfigFrame {
    pub version: u8,
    #[serde(rename = "type")]
    pub frame_type: String,
    pub device: DeviceRef,
    pub session_id: Uuid,
    pub nonce: String,
    pub expires_at: i64,
    pub known_revision: u64,
    pub signature: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevisionFrame {
    pub version: u8,
    #[serde(rename = "type")]
    pub frame_type: String,
    pub device: DeviceRef,
    pub session_id: Uuid,
    pub nonce: String,
    pub revision: u64,
    pub scope_sha256: String,
    pub content_sha256: String,
    pub valid_until: i64,
    pub signature: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportOutcome {
    Applied,
    Failed,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReportFrame {
    pub version: u8,
    #[serde(rename = "type")]
    pub frame_type: String,
    pub device: DeviceRef,
    pub session_id: Uuid,
    pub nonce: String,
    pub expires_at: i64,
    pub revision: u64,
    pub outcome: ReportOutcome,
    pub signature: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErrorFrame {
    pub version: u8,
    #[serde(rename = "type")]
    pub frame_type: String,
    pub code: NativePairingErrorCode,
}

impl ErrorFrame {
    pub fn new(code: NativePairingErrorCode) -> Self {
        Self {
            version: NATIVE_PAIRING_VERSION,
            frame_type: "error".to_string(),
            code,
        }
    }
}

/// Canonical editable Service Probe entry synced across Hub, Console, Desktop Pilot, and Android Pilot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceProbeEntry {
    pub id: String,
    pub name: String,
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon_key: Option<String>,
    #[serde(default)]
    pub pinned: bool,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_true() -> bool {
    true
}

pub const MAX_SERVICE_PROBES: usize = 64;

/// Built-in 13 FlClash-parity service connectivity probes (Google, GitHub, YouTube, ChatGPT,
/// Claude, Gemini, Netflix, Disney+, Prime Video, Spotify, TikTok, Discord, Bilibili).
pub fn default_service_probes() -> Vec<ServiceProbeEntry> {
    vec![
        ServiceProbeEntry {
            id: "google".into(),
            name: "Google".into(),
            url: "https://www.gstatic.com/generate_204".into(),
            icon_key: Some("google".into()),
            pinned: true,
            enabled: true,
        },
        ServiceProbeEntry {
            id: "github".into(),
            name: "GitHub".into(),
            url: "https://github.com/favicon.ico".into(),
            icon_key: Some("github".into()),
            pinned: true,
            enabled: true,
        },
        ServiceProbeEntry {
            id: "youtube".into(),
            name: "YouTube".into(),
            url: "https://www.youtube.com/generate_204".into(),
            icon_key: Some("youtube".into()),
            pinned: true,
            enabled: true,
        },
        ServiceProbeEntry {
            id: "chatgpt".into(),
            name: "ChatGPT".into(),
            url: "https://chatgpt.com/cdn-cgi/trace".into(),
            icon_key: Some("chatgpt".into()),
            pinned: false,
            enabled: true,
        },
        ServiceProbeEntry {
            id: "claude".into(),
            name: "Claude".into(),
            url: "https://claude.ai/".into(),
            icon_key: Some("claude".into()),
            pinned: false,
            enabled: true,
        },
        ServiceProbeEntry {
            id: "gemini".into(),
            name: "Gemini".into(),
            url: "https://gemini.google.com/".into(),
            icon_key: Some("gemini".into()),
            pinned: false,
            enabled: true,
        },
        ServiceProbeEntry {
            id: "netflix".into(),
            name: "Netflix".into(),
            url: "https://www.netflix.com/".into(),
            icon_key: Some("netflix".into()),
            pinned: false,
            enabled: true,
        },
        ServiceProbeEntry {
            id: "disney".into(),
            name: "Disney+".into(),
            url: "https://www.disneyplus.com/".into(),
            icon_key: Some("disney".into()),
            pinned: false,
            enabled: true,
        },
        ServiceProbeEntry {
            id: "prime-video".into(),
            name: "Prime Video".into(),
            url: "https://www.primevideo.com/".into(),
            icon_key: Some("prime".into()),
            pinned: false,
            enabled: true,
        },
        ServiceProbeEntry {
            id: "spotify".into(),
            name: "Spotify".into(),
            url: "https://open.spotify.com/".into(),
            icon_key: Some("spotify".into()),
            pinned: false,
            enabled: true,
        },
        ServiceProbeEntry {
            id: "tiktok".into(),
            name: "TikTok".into(),
            url: "https://www.tiktok.com/".into(),
            icon_key: Some("tiktok".into()),
            pinned: false,
            enabled: true,
        },
        ServiceProbeEntry {
            id: "discord".into(),
            name: "Discord".into(),
            url: "https://discord.com/api/v10/gateway".into(),
            icon_key: Some("discord".into()),
            pinned: false,
            enabled: true,
        },
        ServiceProbeEntry {
            id: "bilibili".into(),
            name: "Bilibili".into(),
            url: "https://api.bilibili.com/x/web-interface/nav".into(),
            icon_key: Some("bilibili".into()),
            pinned: false,
            enabled: true,
        },
    ]
}

pub fn validate_service_probes(
    entries: &[ServiceProbeEntry],
) -> Result<(), NativePairingErrorCode> {
    if entries.len() > MAX_SERVICE_PROBES {
        return Err(NativePairingErrorCode::InvalidRequest);
    }
    let mut seen = std::collections::BTreeSet::new();
    for entry in entries {
        let id = entry.id.trim();
        let name = entry.name.trim();
        let url = entry.url.trim();
        if id.is_empty()
            || id.len() > 64
            || name.is_empty()
            || name.len() > 64
            || url.len() > 512
            || !(url.starts_with("https://") || url.starts_with("http://127.0.0.1"))
            || !seen.insert(id.to_string())
        {
            return Err(NativePairingErrorCode::InvalidRequest);
        }
    }
    Ok(())
}

/// Authenticated device request to push an updated service probe catalog to the paired Hub
/// so all paired Desktop and Android Pilot devices stay synchronized.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceProbesSyncRequest {
    pub version: u8,
    pub frame_type: String,
    pub hub_id: Uuid,
    pub device_id: Uuid,
    pub session_id: Uuid,
    pub issued_at: i64,
    pub nonce: String,
    pub service_probes: Vec<ServiceProbeEntry>,
    pub signature: String,
}

/// Authenticated device request to read a sanitized read-only Fleet Commander Level 1
/// (`fleet.observe`) snapshot from the paired Hub (`010-CMD`).
///
/// Strictly rejected with `403 Forbidden` unless the Owner explicitly granted
/// `fleet.observe` capability to this specific `device_id` on the Hub.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FleetObserveSnapshotRequest {
    pub version: u8,
    pub frame_type: String,
    pub hub_id: Uuid,
    pub device_id: Uuid,
    pub session_id: Uuid,
    pub issued_at: i64,
    pub nonce: String,
    #[serde(default = "default_fleet_window")]
    pub window: String,
    pub signature: String,
}

fn default_fleet_window() -> String {
    "24h".to_string()
}

/// Authenticated device request to invoke Hub's authoritative read-only Routing Explain
/// evaluator under Fleet Commander Level 1 (`fleet.observe`, `010-CMD`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FleetRoutingExplainRequest {
    pub version: u8,
    pub frame_type: String,
    pub hub_id: Uuid,
    pub device_id: Uuid,
    pub session_id: Uuid,
    pub issued_at: i64,
    pub nonce: String,
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subscription_id: Option<Uuid>,
    pub signature: String,
}

/// Synced Pilot client preferences (009-I): Bento magnet layout, custom rule overrides,
/// and UI appearance shared across all paired Desktop & Android devices for this Hub.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PilotSyncedPrefs {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dashboard_layout: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hidden_cards: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skin: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub theme_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub custom_rule_overrides: Vec<String>,
}

pub fn validate_pilot_synced_prefs(prefs: &PilotSyncedPrefs) -> Result<(), NativePairingErrorCode> {
    if let Some(layout) = &prefs.dashboard_layout {
        if layout.len() > 32 || layout.iter().any(|s| s.is_empty() || s.len() > 48) {
            return Err(NativePairingErrorCode::InvalidRequest);
        }
    }
    if prefs.hidden_cards.len() > 32
        || prefs.hidden_cards.iter().any(|s| s.is_empty() || s.len() > 48)
    {
        return Err(NativePairingErrorCode::InvalidRequest);
    }
    if prefs.custom_rule_overrides.len() > 256
        || prefs
            .custom_rule_overrides
            .iter()
            .any(|s| s.trim().is_empty() || s.len() > 200 || s.contains('\n') || s.contains('\r'))
    {
        return Err(NativePairingErrorCode::InvalidRequest);
    }
    Ok(())
}

/// Authenticated device request to pull (`op = "get"`) or push (`op = "set"`) Pilot synced preferences.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PilotPrefsSyncRequest {
    pub version: u8,
    pub frame_type: String,
    pub hub_id: Uuid,
    pub device_id: Uuid,
    pub session_id: Uuid,
    pub issued_at: i64,
    pub nonce: String,
    pub op: String, // "get" | "set"
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefs: Option<PilotSyncedPrefs>,
    pub signature: String,
}

/// Authenticated device request to create an audited two-phase `OperationsPlan`
/// under Fleet Commander Level 2 (`fleet.operate`, `010-CMD`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FleetOperatePlanRequest {
    pub version: u8,
    pub frame_type: String,
    pub hub_id: Uuid,
    pub device_id: Uuid,
    pub session_id: Uuid,
    pub issued_at: i64,
    pub nonce: String,
    pub action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_id: Option<String>,
    #[serde(default)]
    pub payload: Value,
    pub signature: String,
}

/// Authenticated device request to commit a previously created `OperationsPlan`
/// under Fleet Commander Level 2 (`fleet.operate`, `010-CMD`) after local OS/biometric confirmation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FleetOperateCommitRequest {
    pub version: u8,
    pub frame_type: String,
    pub hub_id: Uuid,
    pub device_id: Uuid,
    pub session_id: Uuid,
    pub issued_at: i64,
    pub nonce: String,
    pub plan_id: String,
    #[serde(default)]
    pub confirm_high_risk: bool,
    #[serde(default)]
    pub biometric_attested: bool,
    pub signature: String,
}

/// HTTP response envelope for `POST /native/v1/config`.
///
/// The inner `revision` is a pure frozen `native-pairing-v1` `RevisionFrame` verified with the
/// Hub's Ed25519 key, and `SHA256(base64_decode(payload_b64))` MUST equal `revision.content_sha256`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigFetchResponse {
    pub revision: RevisionFrame,
    pub payload_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub routing_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_naming_preset: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subscription_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub service_probes: Vec<ServiceProbeEntry>,
    #[serde(default)]
    pub service_probes_revision: u64,
    #[serde(default)]
    pub fleet_observe_authorized: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fleet_observe_expires_at: Option<i64>,
    #[serde(default)]
    pub fleet_operate_authorized: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fleet_operate_expires_at: Option<i64>,
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex::encode(digest)
}

pub fn random_hex32() -> Result<String, NativePairingErrorCode> {
    let mut buf = [0u8; 32];
    SystemRandom::new()
        .fill(&mut buf)
        .map_err(|_| NativePairingErrorCode::Unavailable)?;
    Ok(hex::encode(buf))
}

pub fn key_fingerprint(public_key_hex: &str) -> String {
    let digest = sha256_hex(public_key_hex.as_bytes());
    let short = &digest[..16].to_ascii_uppercase();
    format!(
        "{}-{}-{}-{}",
        &short[0..4],
        &short[4..8],
        &short[8..12],
        &short[12..16]
    )
}

pub fn derive_comparison_code(nonce_hex: &str, request_id: Uuid, device_key_hex: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(SIGNING_PREFIX);
    hasher.update(b"comparison_code/");
    hasher.update(nonce_hex.as_bytes());
    hasher.update(b"/");
    hasher.update(request_id.to_string().as_bytes());
    hasher.update(b"/");
    hasher.update(device_key_hex.as_bytes());
    let digest = hasher.finalize();
    let num = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]) % 1_000_000;
    format!("{num:06}")
}

pub fn validate_uuid_v4(value: Uuid) -> Result<(), NativePairingErrorCode> {
    if value.get_version_num() == 4 {
        Ok(())
    } else {
        Err(NativePairingErrorCode::InvalidRequest)
    }
}

pub fn validate_hex32(value: &str) -> Result<(), NativePairingErrorCode> {
    if value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        Ok(())
    } else {
        Err(NativePairingErrorCode::InvalidRequest)
    }
}

pub fn validate_signature_hex(value: &str) -> Result<(), NativePairingErrorCode> {
    if value.len() == 128
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        Ok(())
    } else {
        Err(NativePairingErrorCode::InvalidProof)
    }
}

pub fn validate_comparison_code(value: &str) -> Result<(), NativePairingErrorCode> {
    if value.len() == 6 && value.bytes().all(|b| b.is_ascii_digit()) {
        Ok(())
    } else {
        Err(NativePairingErrorCode::InvalidRequest)
    }
}

pub fn validate_timestamp(ts: i64) -> Result<(), NativePairingErrorCode> {
    if (1..=MAX_JSON_SAFE_INT).contains(&ts) {
        Ok(())
    } else {
        Err(NativePairingErrorCode::InvalidRequest)
    }
}

/// Validates a canonical HTTPS DNS origin per `schemas/native-pairing-v1.json`.
pub fn validate_canonical_origin(origin: &str) -> Result<(), NativePairingErrorCode> {
    if !origin.is_ascii() || origin.len() > 267 {
        return Err(NativePairingErrorCode::InvalidRequest);
    }
    let Some(authority) = origin.strip_prefix("https://") else {
        return Err(NativePairingErrorCode::InvalidRequest);
    };
    if authority.is_empty()
        || authority.contains('/')
        || authority.contains('?')
        || authority.contains('#')
        || authority.contains('@')
        || authority.bytes().any(|b| b.is_ascii_whitespace())
    {
        return Err(NativePairingErrorCode::InvalidRequest);
    }

    let (host, port_opt) = match authority.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };

    if let Some(port_str) = port_opt {
        if port_str.is_empty()
            || port_str.starts_with('0')
            || !port_str.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(NativePairingErrorCode::InvalidRequest);
        }
        let port: u16 = port_str
            .parse()
            .map_err(|_| NativePairingErrorCode::InvalidRequest)?;
        if port == 0 || port == 443 {
            return Err(NativePairingErrorCode::InvalidRequest);
        }
    }

    if host.is_empty() || host.len() > 253 || host.starts_with('.') || host.ends_with('.') {
        return Err(NativePairingErrorCode::InvalidRequest);
    }

    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 {
        return Err(NativePairingErrorCode::InvalidRequest);
    }
    for (idx, label) in labels.iter().enumerate() {
        if label.is_empty() || label.len() > 63 {
            return Err(NativePairingErrorCode::InvalidRequest);
        }
        if idx + 1 == labels.len() {
            // TLD must be 2..=63 lowercase ASCII letters (automatically rejects IPv4 literals).
            if label.len() < 2 || !label.bytes().all(|b| b.is_ascii_lowercase()) {
                return Err(NativePairingErrorCode::InvalidRequest);
            }
        } else {
            if label.starts_with('-') || label.ends_with('-') {
                return Err(NativePairingErrorCode::InvalidRequest);
            }
            if !label
                .bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
            {
                return Err(NativePairingErrorCode::InvalidRequest);
            }
        }
    }

    Ok(())
}

pub fn validate_hub_ref(hub: &HubRef) -> Result<(), NativePairingErrorCode> {
    validate_uuid_v4(hub.id)?;
    validate_canonical_origin(&hub.origin)
}

pub fn validate_device_ref(device: &DeviceRef) -> Result<(), NativePairingErrorCode> {
    validate_hub_ref(&device.hub)?;
    validate_uuid_v4(device.account_id)?;
    validate_uuid_v4(device.device_id)
}

pub fn canonicalize_scope(scope: &[ScopeEntry]) -> Result<Vec<ScopeEntry>, NativePairingErrorCode> {
    if scope.is_empty() || scope.len() > MAX_SCOPE_ITEMS {
        return Err(NativePairingErrorCode::InvalidRequest);
    }
    let mut sorted = Vec::with_capacity(scope.len());
    for entry in scope {
        validate_uuid_v4(entry.pair_id)?;
        validate_uuid_v4(entry.grant_id)?;
        validate_uuid_v4(entry.endpoint_id)?;
        sorted.push(entry.clone());
    }
    sorted.sort();
    for pair in sorted.windows(2) {
        if pair[0] == pair[1] {
            return Err(NativePairingErrorCode::InvalidRequest);
        }
    }
    Ok(sorted)
}

pub fn validate_canonical_scope(scope: &[ScopeEntry]) -> Result<(), NativePairingErrorCode> {
    let canonical = canonicalize_scope(scope)?;
    if canonical != scope {
        return Err(NativePairingErrorCode::InvalidRequest);
    }
    Ok(())
}

pub fn scope_sha256(scope: &[ScopeEntry]) -> Result<String, NativePairingErrorCode> {
    let canonical = canonicalize_scope(scope)?;
    let value =
        serde_json::to_value(&canonical).map_err(|_| NativePairingErrorCode::InvalidRequest)?;
    let bytes = jcs_bytes(&value)?;
    Ok(sha256_hex(&bytes))
}

/// Deterministic RFC 8785 JCS serializer for JSON values used in native-pairing-v1 frames
/// (objects, arrays, strings, integers, booleans, null; rejects floats/NaN/Infinity).
pub fn jcs_bytes(value: &Value) -> Result<Vec<u8>, NativePairingErrorCode> {
    let mut out = Vec::new();
    write_jcs(value, &mut out)?;
    Ok(out)
}

fn write_jcs(value: &Value, out: &mut Vec<u8>) -> Result<(), NativePairingErrorCode> {
    match value {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::Number(num) => {
            if let Some(i) = num.as_i64() {
                out.extend_from_slice(i.to_string().as_bytes());
            } else if let Some(u) = num.as_u64() {
                out.extend_from_slice(u.to_string().as_bytes());
            } else {
                return Err(NativePairingErrorCode::InvalidRequest);
            }
        }
        Value::String(s) => {
            let encoded =
                serde_json::to_string(s).map_err(|_| NativePairingErrorCode::InvalidRequest)?;
            out.extend_from_slice(encoded.as_bytes());
        }
        Value::Array(items) => {
            out.push(b'[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                write_jcs(item, out)?;
            }
            out.push(b']');
        }
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));
            out.push(b'{');
            for (idx, (k, v)) in entries.into_iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                let encoded_key =
                    serde_json::to_string(k).map_err(|_| NativePairingErrorCode::InvalidRequest)?;
                out.extend_from_slice(encoded_key.as_bytes());
                out.push(b':');
                write_jcs(v, out)?;
            }
            out.push(b'}');
        }
    }
    Ok(())
}

pub fn signing_input_for<T: Serialize>(frame: &T) -> Result<Vec<u8>, NativePairingErrorCode> {
    let mut val =
        serde_json::to_value(frame).map_err(|_| NativePairingErrorCode::InvalidRequest)?;
    let Some(obj) = val.as_object_mut() else {
        return Err(NativePairingErrorCode::InvalidRequest);
    };
    obj.remove("signature");
    let canonical = jcs_bytes(&val)?;
    let mut input = Vec::with_capacity(SIGNING_PREFIX.len() + canonical.len());
    input.extend_from_slice(SIGNING_PREFIX);
    input.extend_from_slice(&canonical);
    Ok(input)
}

pub fn sign_frame<T: Serialize>(
    frame: &T,
    keypair: &Ed25519KeyPair,
) -> Result<String, NativePairingErrorCode> {
    let input = signing_input_for(frame)?;
    let sig = keypair.sign(&input);
    Ok(hex::encode(sig.as_ref()))
}

pub fn verify_frame<T: Serialize>(
    frame: &T,
    signature_hex: &str,
    public_key_hex: &str,
) -> Result<(), NativePairingErrorCode> {
    validate_signature_hex(signature_hex)?;
    validate_hex32(public_key_hex)?;
    let sig_bytes = hex::decode(signature_hex).map_err(|_| NativePairingErrorCode::InvalidProof)?;
    let pub_bytes =
        hex::decode(public_key_hex).map_err(|_| NativePairingErrorCode::InvalidProof)?;
    let input = signing_input_for(frame)?;
    let verifier = UnparsedPublicKey::new(&ED25519, pub_bytes);
    verifier
        .verify(&input, &sig_bytes)
        .map_err(|_| NativePairingErrorCode::InvalidProof)
}

pub fn generate_ed25519_pkcs8() -> Result<(Vec<u8>, String), NativePairingErrorCode> {
    let rng = SystemRandom::new();
    let pkcs8 =
        Ed25519KeyPair::generate_pkcs8(&rng).map_err(|_| NativePairingErrorCode::Unavailable)?;
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
        .map_err(|_| NativePairingErrorCode::Unavailable)?;
    let pub_hex = hex::encode(kp.public_key().as_ref());
    Ok((pkcs8.as_ref().to_vec(), pub_hex))
}

pub fn keypair_from_pkcs8(
    pkcs8: &[u8],
) -> Result<(Ed25519KeyPair, String), NativePairingErrorCode> {
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8).map_err(|_| NativePairingErrorCode::InvalidProof)?;
    let pub_hex = hex::encode(kp.public_key().as_ref());
    Ok((kp, pub_hex))
}

pub fn validate_invitation_frame(inv: &InvitationFrame) -> Result<(), NativePairingErrorCode> {
    if inv.version != NATIVE_PAIRING_VERSION {
        return Err(NativePairingErrorCode::UnsupportedVersion);
    }
    if inv.frame_type != "invitation" {
        return Err(NativePairingErrorCode::InvalidRequest);
    }
    validate_hub_ref(&inv.hub)?;
    validate_uuid_v4(inv.account_id)?;
    validate_uuid_v4(inv.invitation_id)?;
    validate_hex32(&inv.scope_sha256)?;
    validate_timestamp(inv.issued_at)?;
    validate_timestamp(inv.expires_at)?;
    if inv.expires_at <= inv.issued_at || inv.expires_at - inv.issued_at > MAX_INVITATION_TTL_SECS {
        return Err(NativePairingErrorCode::InvalidRequest);
    }
    validate_hex32(&inv.secret)?;
    validate_signature_hex(&inv.signature)
}

/// Encodes an invitation frame into the exact `<origin>/pair#<base64url(JCS(invitation))>` carrier.
pub fn encode_invitation_carrier(inv: &InvitationFrame) -> Result<String, NativePairingErrorCode> {
    validate_invitation_frame(inv)?;
    let val = serde_json::to_value(inv).map_err(|_| NativePairingErrorCode::InvalidRequest)?;
    let jcs = jcs_bytes(&val)?;
    let encoded = URL_SAFE_NO_PAD.encode(&jcs);
    let carrier = format!("{}/pair#{encoded}", inv.hub.origin);
    if !carrier.is_ascii() || carrier.len() > MAX_CARRIER_BYTES {
        return Err(NativePairingErrorCode::InvalidRequest);
    }
    Ok(carrier)
}

/// Decodes and strictly validates an invitation carrier (`<origin>/pair#<base64url>`).
pub fn decode_invitation_carrier(carrier: &str) -> Result<InvitationFrame, NativePairingErrorCode> {
    let trimmed = carrier.trim();
    if trimmed.is_empty() || !trimmed.is_ascii() || trimmed.len() > MAX_CARRIER_BYTES {
        return Err(NativePairingErrorCode::InvalidRequest);
    }
    let Some((prefix, fragment)) = trimmed.split_once("/pair#") else {
        return Err(NativePairingErrorCode::InvalidRequest);
    };
    validate_canonical_origin(prefix)?;
    if fragment.is_empty()
        || !fragment
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(NativePairingErrorCode::InvalidRequest);
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(fragment)
        .map_err(|_| NativePairingErrorCode::InvalidRequest)?;
    let inv: InvitationFrame =
        serde_json::from_slice(&decoded).map_err(|_| NativePairingErrorCode::InvalidRequest)?;
    validate_invitation_frame(&inv)?;
    if inv.hub.origin != prefix {
        return Err(NativePairingErrorCode::InvalidRequest);
    }
    // Strict byte-for-byte canonical round-trip check per spec.
    let reencoded = encode_invitation_carrier(&inv)?;
    if reencoded != trimmed {
        return Err(NativePairingErrorCode::InvalidRequest);
    }
    Ok(inv)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_frozen_fixture_frames_and_scope_sha256() {
        let raw = include_str!("../fixtures/native-pairing-v1/frames.json");
        let frames: Vec<Value> = serde_json::from_str(raw).expect("valid fixture json");
        assert_eq!(frames.len(), 11);

        let inv: InvitationFrame = serde_json::from_value(frames[0].clone()).unwrap();
        let begin: BeginFrame = serde_json::from_value(frames[1].clone()).unwrap();
        let challenge: ChallengeFrame = serde_json::from_value(frames[2].clone()).unwrap();
        let finish: FinishFrame = serde_json::from_value(frames[3].clone()).unwrap();
        let paired: PairedFrame = serde_json::from_value(frames[4].clone()).unwrap();
        let session_req: SessionRequestFrame = serde_json::from_value(frames[5].clone()).unwrap();
        let session: SessionFrame = serde_json::from_value(frames[6].clone()).unwrap();
        let read_cfg: ReadConfigFrame = serde_json::from_value(frames[7].clone()).unwrap();
        let revision: RevisionFrame = serde_json::from_value(frames[8].clone()).unwrap();
        let report: ReportFrame = serde_json::from_value(frames[9].clone()).unwrap();
        let err: ErrorFrame = serde_json::from_value(frames[10].clone()).unwrap();

        validate_invitation_frame(&inv).unwrap();
        assert_eq!(begin.invitation, inv);
        assert_eq!(finish.challenge, challenge);
        assert_eq!(paired.device, session_req.device);
        assert_eq!(session.device, read_cfg.device);
        assert_eq!(revision.revision, 1);
        assert_eq!(report.outcome, ReportOutcome::Applied);
        assert_eq!(err.code, NativePairingErrorCode::Replay);

        // Must match frozen fixture digest verbatim!
        let computed = scope_sha256(&challenge.binding.scope).unwrap();
        assert_eq!(computed, inv.scope_sha256);
        assert_eq!(computed, revision.scope_sha256);
    }

    #[test]
    fn signs_verifies_and_roundtrips_carrier() {
        let (hub_pkcs8, hub_pub) = generate_ed25519_pkcs8().unwrap();
        let (hub_kp, _) = keypair_from_pkcs8(&hub_pkcs8).unwrap();

        let scope = vec![ScopeEntry {
            pair_id: Uuid::new_v4(),
            grant_id: Uuid::new_v4(),
            endpoint_id: Uuid::new_v4(),
        }];
        let mut inv = InvitationFrame {
            version: NATIVE_PAIRING_VERSION,
            frame_type: "invitation".to_string(),
            hub: HubRef {
                id: Uuid::new_v4(),
                origin: "https://hub.example.invalid:8443".to_string(),
            },
            account_id: Uuid::new_v4(),
            invitation_id: Uuid::new_v4(),
            scope_sha256: scope_sha256(&scope).unwrap(),
            issued_at: 1_700_000_000,
            expires_at: 1_700_000_600,
            secret: random_hex32().unwrap(),
            signature: String::new(),
        };
        inv.signature = sign_frame(&inv, &hub_kp).unwrap();
        verify_frame(&inv, &inv.signature, &hub_pub).unwrap();

        let carrier = encode_invitation_carrier(&inv).unwrap();
        assert!(carrier.starts_with("https://hub.example.invalid:8443/pair#"));
        assert!(carrier.len() <= MAX_CARRIER_BYTES);
        let decoded = decode_invitation_carrier(&carrier).unwrap();
        assert_eq!(decoded, inv);

        // Tamper detection
        let mut tampered = inv.clone();
        tampered.expires_at += 1;
        assert_eq!(
            verify_frame(&tampered, &tampered.signature, &hub_pub),
            Err(NativePairingErrorCode::InvalidProof)
        );
    }

    #[test]
    fn rejects_invalid_origins() {
        assert!(validate_canonical_origin("https://hub.example.invalid").is_ok());
        assert!(validate_canonical_origin("https://hub.example.invalid:8443").is_ok());
        assert!(validate_canonical_origin("https://hub.example.invalid:443").is_err());
        assert!(validate_canonical_origin("http://hub.example.invalid").is_err());
        assert!(validate_canonical_origin("https://127.0.0.1:8443").is_err());
        assert!(validate_canonical_origin("https://HUB.example.invalid").is_err());
        assert!(validate_canonical_origin("https://hub.example.invalid/").is_err());
        assert!(validate_canonical_origin("https://hub.example.invalid.").is_err());
        assert!(validate_canonical_origin("https://user@hub.example.invalid").is_err());
        assert!(validate_canonical_origin("https://hub.example.invalid:08443").is_err());
    }
}
