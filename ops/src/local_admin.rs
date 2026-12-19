//! Local Admin v1 contains only explicit read projections. Never serialize a
//! product configuration, credential or authorization object into a snapshot.
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{fs, path::Path, time::Duration};
use time::OffsetDateTime;
use tokio::{net::UnixStream, process::Command};

pub const VERSION: u16 = 1;
pub const MAX_BYTES: usize = 1_048_576;

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub operation: Operation,
    pub version: u16,
    pub product: String,
    pub instance_id: String,
    pub offset: u32,
    pub limit: u16,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
    LocalSnapshot,
}

pub enum Frame<T> {
    Read(Request),
    V2(crate::local_admin_v2::Request),
    Legacy(T),
}

pub async fn receive<T: DeserializeOwned>(
    stream: &mut UnixStream,
) -> Result<Frame<T>, &'static str> {
    use tokio::io::AsyncReadExt;
    if !same_user(stream) {
        return Err("forbidden");
    }
    let mut bytes = Vec::new();
    tokio::time::timeout(
        Duration::from_secs(3),
        stream.take(MAX_BYTES as u64 + 1).read_to_end(&mut bytes),
    )
    .await
    .map_err(|_| "invalid_request")?
    .map_err(|_| "invalid_request")?;
    decode(&bytes)
}

pub fn encode(snapshot: Snapshot) -> Result<serde_json::Value, &'static str> {
    let bytes = serde_json::to_vec(&snapshot).map_err(|_| "unavailable")?;
    if bytes.len() + br#"{"result":}"#.len() > MAX_BYTES {
        return Err("too_large");
    }
    serde_json::from_slice(&bytes).map_err(|_| "unavailable")
}

/// Check the kernel-reported identity in addition to the socket mode.
pub fn same_user(stream: &UnixStream) -> bool {
    // SAFETY: geteuid has no arguments or memory preconditions.
    let uid = unsafe { libc::geteuid() };
    stream.peer_cred().is_ok_and(|peer| peer.uid() == uid)
}

#[derive(Default)]
struct RouteMeta {
    has_operation: bool,
    is_local_snapshot: bool,
    has_method: bool,
    has_version_or_product: bool,
    version_value: Option<u64>,
    invalid_version_type: bool,
}

// Read the envelope without constructing a map that silently overwrites keys.
struct Route;

impl<'de> serde::de::Visitor<'de> for Route {
    type Value = RouteMeta;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a single local command object")
    }

    fn visit_map<M: serde::de::MapAccess<'de>>(self, mut map: M) -> Result<RouteMeta, M::Error> {
        let mut keys = std::collections::BTreeSet::new();
        let mut meta = RouteMeta::default();
        while let Some(key) = map.next_key::<String>()? {
            match key.as_str() {
                "operation" => {
                    meta.has_operation = true;
                    meta.is_local_snapshot |= map.next_value::<String>()? == "local_snapshot";
                }
                "method" => {
                    meta.has_method = true;
                    map.next_value::<serde::de::IgnoredAny>()?;
                }
                "version" => {
                    meta.has_version_or_product = true;
                    let value = map.next_value::<serde_json::Value>()?;
                    if let Some(v) = value.as_u64() {
                        meta.version_value = Some(v);
                    } else {
                        meta.invalid_version_type = true;
                    }
                }
                "product" => {
                    meta.has_version_or_product = true;
                    map.next_value::<serde::de::IgnoredAny>()?;
                }
                _ => {
                    map.next_value::<serde::de::IgnoredAny>()?;
                }
            }
            if !keys.insert(key) {
                return Err(serde::de::Error::custom("duplicate field"));
            }
        }
        Ok(meta)
    }
}

pub fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<Frame<T>, &'static str> {
    if bytes.len() > MAX_BYTES {
        return Err("too_large");
    }
    let mut input = serde_json::Deserializer::from_slice(bytes);
    let meta =
        serde::Deserializer::deserialize_map(&mut input, Route).map_err(|_| "invalid_request")?;
    if meta.has_method {
        if meta.has_operation || meta.invalid_version_type {
            return Err("invalid_request");
        }
        if let Some(v) = meta.version_value
            && v != u64::from(crate::local_admin_v2::VERSION)
        {
            return Err("not_supported");
        }
        let request =
            crate::local_admin_v2::decode_request(bytes).map_err(|err| err.code.as_str())?;
        return Ok(Frame::V2(request));
    }
    if meta.is_local_snapshot || meta.has_version_or_product {
        if bytes.len() > 4096 {
            return Err("too_large");
        }
        // Parse from the original bytes to reject duplicate keys.
        let request: Request = serde_json::from_slice(bytes).map_err(|_| "invalid_request")?;
        if request.version != VERSION {
            return Err("not_supported");
        }
        if !(1..=100).contains(&request.limit) || request.offset > 1_000_000 {
            return Err("invalid_request");
        }
        return Ok(Frame::Read(request));
    }
    serde_json::from_slice(bytes)
        .map(Frame::Legacy)
        .map_err(|_| "invalid_request")
}

impl Request {
    pub fn check(&self, product: &str, id: &str) -> Result<(), &'static str> {
        if self.product != product || self.instance_id != id {
            Err("wrong_instance")
        } else {
            Ok(())
        }
    }

    /// Each collection uses the same offset. Scalars are returned on all pages.
    pub fn page<T>(&self, rows: impl Iterator<Item = T>, next: &mut Option<u32>) -> Vec<T> {
        let mut remaining = rows.skip(self.offset as usize);
        let page = remaining.by_ref().take(self.limit as usize).collect();
        if remaining.next().is_some() {
            *next = Some(self.offset + u32::from(self.limit));
        }
        page
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    pub version: u16,
    pub product: String,
    pub instance_id: String,
    pub name: String,
    pub product_version: String,
    pub observed_at: String,
    pub health: String,
    pub capabilities: Vec<String>,
    pub next_offset: Option<u32>,
    pub resources: Resources,
    pub users: Vec<User>,
    pub devices: Vec<Device>,
    pub subscriptions: Vec<Subscription>,
    pub policy: Option<Policy>,
    pub endpoints: Vec<Endpoint>,
    pub cores: Vec<Core>,
    pub beacon: Option<Beacon>,
    pub certificates: Vec<Certificate>,
    pub pairs: Vec<Pair>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct User {
    pub id: String,
    pub name: String,
    pub disabled: bool,
    pub deleting: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Device {
    pub id: String,
    pub user_id: String,
    pub name: String,
    pub disabled: bool,
    pub revoked: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Subscription {
    pub id: String,
    pub device_id: String,
    pub phase: String,
    pub expires_at: Option<String>,
    pub expired: bool,
    pub policy: String,
    pub enabled: bool,
    pub binding_count: usize,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub default_policy: String,
    pub source: Option<String>,
    pub updated_at: Option<String>,
    pub status: String,
    pub rule_count: usize,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pair {
    pub id: String,
    pub peer_id: String,
    pub status: String,
    pub desired_revision: Option<u64>,
    pub acknowledged_revision: Option<u64>,
    pub last_seen: Option<String>,
    pub revocation_confirmed: bool,
    pub grant: Option<Grant>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub id: String,
    pub enabled: bool,
    pub expires_at: Option<String>,
    pub max_authorizations: u32,
    pub endpoint_count: usize,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Endpoint {
    pub id: String,
    pub pair_id: Option<String>,
    pub label: String,
    pub protocol: String,
    pub host: String,
    pub port: u16,
    pub health: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Core {
    pub endpoint_id: String,
    pub engine: String,
    pub pid: Option<u32>,
    pub status: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Beacon {
    pub mode: String,
    pub status: String,
    pub port: Option<u16>,
    pub server_name: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Certificate {
    pub role: String,
    pub status: String,
    pub expires_at: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Resources {
    pub source: String,
    pub rss_bytes: Option<u64>,
    pub cpu_ticks: Option<u64>,
    pub pid: u32,
}

impl Resources {
    pub fn observe() -> Self {
        let rss_bytes = fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|data| {
                data.lines().find_map(|line| {
                    line.strip_prefix("VmRSS:")?
                        .split_whitespace()
                        .next()?
                        .parse::<u64>()
                        .ok()?
                        .checked_mul(1024)
                })
            });
        let cpu_ticks = fs::read_to_string("/proc/self/stat").ok().and_then(|stat| {
            let mut fields = stat.rsplit_once(')')?.1.split_whitespace();
            let user = fields.nth(11)?.parse::<u64>().ok()?;
            user.checked_add(fields.next()?.parse().ok()?)
        });
        Self {
            source: "procfs".into(),
            rss_bytes,
            cpu_ticks,
            pid: std::process::id(),
        }
    }
}

pub fn utc(seconds: i64) -> Option<String> {
    let t = OffsetDateTime::from_unix_timestamp(seconds).ok()?;
    (0..=9999).contains(&t.year()).then(|| {
        format!(
            "{}T{:02}:{:02}:{:02}Z",
            t.date(),
            t.hour(),
            t.minute(),
            t.second()
        )
    })
}

/// Observe only the public leaf's validity window. This does not establish trust,
/// identify a listener's active generation or prove end-to-end connectivity.
pub async fn certificate(role: &str, path: &Path) -> Certificate {
    let mut result = Certificate {
        role: role.into(),
        status: "unknown".into(),
        expires_at: None,
    };
    let mut command = Command::new("openssl");
    command
        .kill_on_drop(true)
        .args(["x509", "-noout", "-dates", "-dateopt", "iso_8601", "-in"])
        .arg(path)
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    if let Ok(Ok(output)) = tokio::time::timeout(Duration::from_secs(2), command.output()).await
        && output.status.success()
        && let Ok(text) = std::str::from_utf8(&output.stdout)
        && let Some((start, end)) = certificate_dates(text)
        && let Some(now) = utc(OffsetDateTime::now_utc().unix_timestamp())
    {
        result.status = if now >= end {
            "expired"
        } else if now < start {
            "not_yet_valid"
        } else {
            "current"
        }
        .into();
        result.expires_at = Some(end);
    }
    result
}

fn certificate_dates(text: &str) -> Option<(String, String)> {
    let date = |key: &str| {
        let s = text.lines().find_map(|line| line.strip_prefix(key))?;
        let s = s.strip_suffix('Z')?.trim_end();
        if s.len() != 19 || !s.is_ascii() {
            return None;
        }
        Some(format!("{}Z", s.replace(' ', "T")))
    };
    Some((date("notBefore=")?, date("notAfter=")?))
}

/// Serialize only a unit enum's wire name, never its enclosing business object.
pub fn wire_name(value: impl Serialize) -> String {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(name)) => name,
        _ => "unknown".into(),
    }
}
