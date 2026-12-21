//! Shared telemetry.v1 types, counter-epoch delta engine, 4-tier bounded SQLite + ring
//! retention store, idempotent federation bucket ingestion, and Grant-scoped export.
//!
//! Strict boundaries:
//! - Isolated `telemetry.sqlite` (`0600`, WAL, <= 64 MiB default cap); zero changes to `state.sqlite`.
//! - Never treats initial cumulative counter or post-reset counter as new delta.
//! - Never interpolates gaps as zero; distinguishes `measured`, `partial`, `missing`, `stale`, `unsupported`.
//! - Decouples `telemetry_revision` from business configuration `revision`.
use anyhow::{Context, Result};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};
use time::OffsetDateTime;

pub const TELEMETRY_SCHEMA_VERSION: u16 = 1;
pub const TELEMETRY_FEDERATION_VERSION: u8 = 1;
pub const SAMPLE_INTERVAL_SECS: i64 = 5;
pub const RAW_RETENTION_SECS: i64 = 3_600;
pub const RAW_MAX_POINTS_PER_SERIES: usize = 720;
pub const MINUTE_RETENTION_SECS: i64 = 86_400;
pub const HOUR_RETENTION_SECS: i64 = 30 * 86_400;
pub const DAY_RETENTION_SECS: i64 = 365 * 86_400;
pub const DEFAULT_MAX_STORAGE_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_RAW_SERIES: usize = 4_096;
pub const MAX_QUERY_POINTS: usize = 720;
pub const MAX_EVENTS_STORED: usize = 2_048;
pub const MAX_FED_BATCH_BUCKETS: usize = 512;
pub const TOMBSTONE_WINDOW_SECS: i64 = 300;
pub const TELEMETRY_DB_FILE: &str = "telemetry.sqlite";

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    Upload,
    Download,
}

impl Direction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Upload => "upload",
            Self::Download => "download",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "upload" => Some(Self::Upload),
            "download" => Some(Self::Download),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TelemetryQuality {
    Measured,
    Partial,
    Missing,
    Stale,
    Unsupported,
}

impl TelemetryQuality {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Measured => "measured",
            Self::Partial => "partial",
            Self::Missing => "missing",
            Self::Stale => "stale",
            Self::Unsupported => "unsupported",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TelemetryResolution {
    #[serde(rename = "raw_5s", alias = "raw5s")]
    Raw5s,
    Minute,
    Hour,
    Day,
}

impl TelemetryResolution {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Raw5s => "raw_5s",
            Self::Minute => "minute",
            Self::Hour => "hour",
            Self::Day => "day",
        }
    }

    pub fn bucket_secs(self) -> i64 {
        match self {
            Self::Raw5s => SAMPLE_INTERVAL_SECS,
            Self::Minute => 60,
            Self::Hour => 3_600,
            Self::Day => 86_400,
        }
    }

    pub fn max_retention_secs(self) -> i64 {
        match self {
            Self::Raw5s => RAW_RETENTION_SECS,
            Self::Minute => MINUTE_RETENTION_SECS,
            Self::Hour => HOUR_RETENTION_SECS,
            Self::Day => DAY_RETENTION_SECS,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct LogicalSeriesKey {
    pub outpost_instance_id: String,
    pub endpoint_id: String,
    pub protocol: String,
    pub authorization_id: String,
    pub direction: Direction,
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct SeriesKey {
    pub outpost_instance_id: String,
    pub endpoint_id: String,
    pub protocol: String,
    pub authorization_id: String,
    pub direction: Direction,
    pub counter_epoch: u64,
}

impl SeriesKey {
    pub fn logical(&self) -> LogicalSeriesKey {
        LogicalSeriesKey {
            outpost_instance_id: self.outpost_instance_id.clone(),
            endpoint_id: self.endpoint_id.clone(),
            protocol: self.protocol.clone(),
            authorization_id: self.authorization_id.clone(),
            direction: self.direction,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RawSamplePoint {
    pub ts: i64,
    pub delta_bytes: Option<u64>,
    pub rate_bps: Option<f64>,
    pub quality: TelemetryQuality,
    pub gap: bool,
    pub counter_epoch: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BucketRecord {
    pub outpost_instance_id: String,
    pub endpoint_id: String,
    pub protocol: String,
    pub authorization_id: String,
    pub direction: Direction,
    pub counter_epoch: u64,
    pub bucket_ts: i64,
    pub delta_bytes: u64,
    pub samples_observed: u32,
    pub samples_expected: u32,
    pub peak_rate_bps: f64,
    pub gap_count: u32,
    pub reset_count: u32,
    pub last_seq: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TelemetryEvent {
    pub id: String,
    pub ts: i64,
    pub severity: String,
    pub category: String,
    pub source: String,
    pub title: String,
    #[serde(default)]
    pub detail: Option<String>,
    #[serde(default)]
    pub endpoint_id: Option<String>,
    #[serde(default)]
    pub pair_id: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FederationTelemetryBatch {
    pub version: u8,
    pub outpost_instance_id: String,
    pub pair_id: String,
    pub grant_id: String,
    pub sent_at: i64,
    pub seq: u64,
    pub buckets: Vec<BucketRecord>,
    #[serde(default)]
    pub events: Vec<TelemetryEvent>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FederationTelemetryAck {
    pub version: u8,
    pub accepted_buckets: usize,
    pub duplicate_buckets: usize,
    pub rejected_buckets: usize,
    pub last_seq: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TelemetrySeriesQuery {
    #[serde(default)]
    pub resolution: Option<TelemetryResolution>,
    #[serde(default)]
    pub from_ts: Option<i64>,
    #[serde(default)]
    pub to_ts: Option<i64>,
    #[serde(default)]
    pub outpost_instance_id: Option<String>,
    #[serde(default)]
    pub endpoint_id: Option<String>,
    #[serde(default)]
    pub protocol: Option<String>,
    #[serde(default)]
    pub authorization_id: Option<String>,
    #[serde(default)]
    pub user_id: Option<String>,
    #[serde(default)]
    pub device_id: Option<String>,
    #[serde(default)]
    pub subscription_id: Option<String>,
    #[serde(default)]
    pub max_points: Option<usize>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StorageStats {
    pub db_path: String,
    pub total_bytes: u64,
    pub max_storage_bytes: u64,
    pub watermark_exceeded: bool,
    pub dropped_samples: u64,
    pub telemetry_revision: u64,
    pub last_sample_ts: Option<i64>,
    pub raw_series_count: usize,
    pub minute_rows: u64,
    pub hour_rows: u64,
    pub day_rows: u64,
    pub event_rows: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct RetentionReport {
    pub pruned_minute: usize,
    pub pruned_hour: usize,
    pub pruned_day: usize,
    pub pruned_events: usize,
    pub watermark_pruned: usize,
    pub total_bytes: u64,
    pub watermark_exceeded: bool,
}

#[derive(Clone, Debug)]
struct PrevSample {
    counter_epoch: u64,
    cumulative_bytes: u64,
    monotonic_ms: u64,
}

#[derive(Clone, Debug)]
pub struct ObserveOutcome {
    pub delta_bytes: Option<u64>,
    pub rate_bps: Option<f64>,
    pub quality: TelemetryQuality,
    pub gap: bool,
    pub reset: bool,
}

#[derive(Default)]
pub struct DeltaEngine {
    prev: BTreeMap<LogicalSeriesKey, PrevSample>,
}

impl DeltaEngine {
    /// Observe a cumulative byte counter reading.
    /// - First observation or epoch change initializes the baseline without inventing a delta spike.
    /// - Counter drop or non-monotonic clock breaks continuity (`reset=true, gap=true, delta=None`).
    pub fn observe(
        &mut self,
        key: &SeriesKey,
        cumulative_bytes: u64,
        monotonic_ms: u64,
    ) -> ObserveOutcome {
        let logical = key.logical();
        let Some(prev) = self.prev.get(&logical).cloned() else {
            self.prev.insert(
                logical,
                PrevSample {
                    counter_epoch: key.counter_epoch,
                    cumulative_bytes,
                    monotonic_ms,
                },
            );
            return ObserveOutcome {
                delta_bytes: None,
                rate_bps: None,
                quality: TelemetryQuality::Partial,
                gap: false,
                reset: false,
            };
        };

        if prev.counter_epoch != key.counter_epoch {
            self.prev.insert(
                logical,
                PrevSample {
                    counter_epoch: key.counter_epoch,
                    cumulative_bytes,
                    monotonic_ms,
                },
            );
            return ObserveOutcome {
                delta_bytes: None,
                rate_bps: None,
                quality: TelemetryQuality::Missing,
                gap: true,
                reset: true,
            };
        }

        if monotonic_ms <= prev.monotonic_ms || cumulative_bytes < prev.cumulative_bytes {
            self.prev.insert(
                logical,
                PrevSample {
                    counter_epoch: key.counter_epoch,
                    cumulative_bytes,
                    monotonic_ms,
                },
            );
            return ObserveOutcome {
                delta_bytes: None,
                rate_bps: None,
                quality: TelemetryQuality::Missing,
                gap: true,
                reset: true,
            };
        }

        let delta = cumulative_bytes - prev.cumulative_bytes;
        let dt_secs = (monotonic_ms - prev.monotonic_ms) as f64 / 1000.0;
        let rate_bps = if dt_secs > 0.0 {
            Some((delta as f64 / dt_secs * 100.0).round() / 100.0)
        } else {
            None
        };
        self.prev.insert(
            logical,
            PrevSample {
                counter_epoch: key.counter_epoch,
                cumulative_bytes,
                monotonic_ms,
            },
        );
        ObserveOutcome {
            delta_bytes: Some(delta),
            rate_bps,
            quality: TelemetryQuality::Measured,
            gap: false,
            reset: false,
        }
    }

    pub fn break_continuity(&mut self, logical: &LogicalSeriesKey) {
        self.prev.remove(logical);
    }
}

pub fn align_bucket(ts: i64, resolution: TelemetryResolution) -> i64 {
    let step = resolution.bucket_secs();
    ts.div_euclid(step) * step
}

pub fn now_unix() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}

pub fn utc_rfc3339(ts: i64) -> String {
    match OffsetDateTime::from_unix_timestamp(ts) {
        Ok(dt) => format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
            dt.year(),
            dt.month() as u8,
            dt.day(),
            dt.hour(),
            dt.minute(),
            dt.second(),
        ),
        Err(_) => "1970-01-01T00:00:00Z".to_string(),
    }
}

pub struct TelemetryStore {
    db_path: PathBuf,
    conn: Connection,
    max_storage_bytes: u64,
    high_watermark_bytes: u64,
    delta: DeltaEngine,
    raw_ring: BTreeMap<LogicalSeriesKey, VecDeque<RawSamplePoint>>,
    telemetry_revision: u64,
    dropped_samples: u64,
    watermark_exceeded: bool,
    last_sample_ts: Option<i64>,
    seq_counter: u64,
}

impl TelemetryStore {
    pub fn open(state_dir: &Path, max_storage_bytes: u64) -> Result<Self> {
        fs::create_dir_all(state_dir).context("ensure telemetry state directory")?;
        let db_path = state_dir.join(TELEMETRY_DB_FILE);
        let conn = Connection::open(&db_path).context("open isolated telemetry.sqlite")?;
        if let Ok(meta) = fs::metadata(&db_path) {
            let mut perms = meta.permissions();
            perms.set_mode(0o600);
            let _ = fs::set_permissions(&db_path, perms);
        }
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA busy_timeout = 3000;
             PRAGMA temp_store = MEMORY;
             CREATE TABLE IF NOT EXISTS telemetry_buckets (
                tier TEXT NOT NULL,
                outpost_instance_id TEXT NOT NULL,
                endpoint_id TEXT NOT NULL,
                protocol TEXT NOT NULL,
                authorization_id TEXT NOT NULL,
                direction TEXT NOT NULL,
                counter_epoch INTEGER NOT NULL,
                bucket_ts INTEGER NOT NULL,
                delta_bytes INTEGER NOT NULL,
                samples_observed INTEGER NOT NULL,
                samples_expected INTEGER NOT NULL,
                peak_rate_bps REAL NOT NULL,
                gap_count INTEGER NOT NULL,
                reset_count INTEGER NOT NULL,
                last_seq INTEGER NOT NULL,
                PRIMARY KEY (tier, outpost_instance_id, endpoint_id, protocol, authorization_id, direction, counter_epoch, bucket_ts)
             ) WITHOUT ROWID;
             CREATE INDEX IF NOT EXISTS idx_tb_tier_ts ON telemetry_buckets (tier, bucket_ts);
             CREATE INDEX IF NOT EXISTS idx_tb_seq ON telemetry_buckets (tier, last_seq);
             CREATE TABLE IF NOT EXISTS telemetry_events (
                id TEXT PRIMARY KEY,
                ts INTEGER NOT NULL,
                severity TEXT NOT NULL,
                category TEXT NOT NULL,
                source TEXT NOT NULL,
                title TEXT NOT NULL,
                detail TEXT,
                endpoint_id TEXT,
                pair_id TEXT
             );
             CREATE INDEX IF NOT EXISTS idx_te_ts ON telemetry_events (ts DESC);
             CREATE TABLE IF NOT EXISTS telemetry_meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
             );",
        )
        .context("initialize telemetry.sqlite schema")?;

        let read_meta_u64 = |key: &str| -> u64 {
            conn.query_row(
                "SELECT value FROM telemetry_meta WHERE key = ?1",
                params![key],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .ok()
            .flatten()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0)
        };
        let telemetry_revision = read_meta_u64("telemetry_revision");
        let dropped_samples = read_meta_u64("dropped_samples");
        let seq_counter = read_meta_u64("seq_counter");
        let last_sample_ts = conn
            .query_row(
                "SELECT value FROM telemetry_meta WHERE key = 'last_sample_ts'",
                [],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .ok()
            .flatten()
            .and_then(|v| v.parse::<i64>().ok());

        let _ = conn.execute(
            "INSERT OR REPLACE INTO telemetry_meta (key, value) VALUES ('schema_version', ?1)",
            params![TELEMETRY_SCHEMA_VERSION.to_string()],
        );

        let max_bytes = max_storage_bytes.max(32 * 1024);
        let high_watermark_bytes = (max_bytes * 7) / 8;
        Ok(Self {
            db_path,
            conn,
            max_storage_bytes: max_bytes,
            high_watermark_bytes,
            delta: DeltaEngine::default(),
            raw_ring: BTreeMap::new(),
            telemetry_revision,
            dropped_samples,
            watermark_exceeded: false,
            last_sample_ts,
            seq_counter,
        })
    }

    pub fn telemetry_revision(&self) -> u64 {
        self.telemetry_revision
    }

    pub fn last_sample_ts(&self) -> Option<i64> {
        self.last_sample_ts
    }

    fn persist_meta(&self) {
        let _ = self.conn.execute(
            "INSERT OR REPLACE INTO telemetry_meta (key, value) VALUES ('telemetry_revision', ?1)",
            params![self.telemetry_revision.to_string()],
        );
        let _ = self.conn.execute(
            "INSERT OR REPLACE INTO telemetry_meta (key, value) VALUES ('dropped_samples', ?1)",
            params![self.dropped_samples.to_string()],
        );
        let _ = self.conn.execute(
            "INSERT OR REPLACE INTO telemetry_meta (key, value) VALUES ('seq_counter', ?1)",
            params![self.seq_counter.to_string()],
        );
        if let Some(ts) = self.last_sample_ts {
            let _ = self.conn.execute(
                "INSERT OR REPLACE INTO telemetry_meta (key, value) VALUES ('last_sample_ts', ?1)",
                params![ts.to_string()],
            );
        }
    }

    fn push_raw_point(&mut self, logical: LogicalSeriesKey, pt: RawSamplePoint, now_ts: i64) {
        if !self.raw_ring.contains_key(&logical) && self.raw_ring.len() >= MAX_RAW_SERIES {
            self.dropped_samples += 1;
            return;
        }
        let ring = self.raw_ring.entry(logical).or_default();
        ring.push_back(pt);
        let cutoff = now_ts - RAW_RETENTION_SECS;
        while ring.len() > RAW_MAX_POINTS_PER_SERIES
            || ring.front().is_some_and(|front| front.ts < cutoff)
        {
            ring.pop_front();
        }
    }

    /// Record a missing/failed poll gap without inventing zeros.
    pub fn record_gap(&mut self, key: &SeriesKey, now_ts: i64) {
        let logical = key.logical();
        self.delta.break_continuity(&logical);
        self.push_raw_point(
            logical,
            RawSamplePoint {
                ts: now_ts,
                delta_bytes: None,
                rate_bps: None,
                quality: TelemetryQuality::Missing,
                gap: true,
                counter_epoch: key.counter_epoch,
            },
            now_ts,
        );
        self.telemetry_revision += 1;
    }

    /// Observe a cumulative core counter reading on Outpost, compute monotonic delta/rate,
    /// update the in-memory 5s ring, and persist into `minute`, `hour`, and `day` SQLite tiers.
    pub fn ingest_local_sample(
        &mut self,
        key: &SeriesKey,
        cumulative_bytes: u64,
        now_ts: i64,
        monotonic_ms: u64,
    ) -> Result<ObserveOutcome> {
        let outcome = self.delta.observe(key, cumulative_bytes, monotonic_ms);
        let logical = key.logical();
        self.push_raw_point(
            logical,
            RawSamplePoint {
                ts: now_ts,
                delta_bytes: outcome.delta_bytes,
                rate_bps: outcome.rate_bps,
                quality: outcome.quality,
                gap: outcome.gap,
                counter_epoch: key.counter_epoch,
            },
            now_ts,
        );
        self.last_sample_ts = Some(now_ts);
        self.telemetry_revision += 1;

        if self.watermark_exceeded {
            self.dropped_samples += 1;
            self.persist_meta();
            return Ok(outcome);
        }

        let delta = outcome.delta_bytes.unwrap_or(0);
        let peak = outcome.rate_bps.unwrap_or(0.0);
        let gap_inc: u32 = u32::from(outcome.gap);
        let reset_inc: u32 = u32::from(outcome.reset);
        let obs_inc: u32 = u32::from(outcome.delta_bytes.is_some());
        self.seq_counter += 1;
        let seq = self.seq_counter;

        let tx = self.conn.transaction()?;
        for (tier, res, expected_cap) in [
            ("minute", TelemetryResolution::Minute, 12u32),
            ("hour", TelemetryResolution::Hour, 720u32),
            ("day", TelemetryResolution::Day, 17_280u32),
        ] {
            let bts = align_bucket(now_ts, res);
            tx.execute(
                "INSERT INTO telemetry_buckets
                 (tier, outpost_instance_id, endpoint_id, protocol, authorization_id, direction, counter_epoch, bucket_ts,
                  delta_bytes, samples_observed, samples_expected, peak_rate_bps, gap_count, reset_count, last_seq)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)
                 ON CONFLICT(tier, outpost_instance_id, endpoint_id, protocol, authorization_id, direction, counter_epoch, bucket_ts)
                 DO UPDATE SET
                    delta_bytes = delta_bytes + excluded.delta_bytes,
                    samples_observed = samples_observed + excluded.samples_observed,
                    samples_expected = MIN(?11, samples_expected + 1),
                    peak_rate_bps = MAX(peak_rate_bps, excluded.peak_rate_bps),
                    gap_count = gap_count + excluded.gap_count,
                    reset_count = reset_count + excluded.reset_count,
                    last_seq = MAX(last_seq, excluded.last_seq)",
                params![
                    tier,
                    key.outpost_instance_id,
                    key.endpoint_id,
                    key.protocol,
                    key.authorization_id,
                    key.direction.as_str(),
                    key.counter_epoch as i64,
                    bts,
                    delta as i64,
                    obs_inc,
                    expected_cap,
                    peak,
                    gap_inc,
                    reset_inc,
                    seq as i64,
                ],
            )?;
        }
        tx.commit()?;
        self.persist_meta();
        Ok(outcome)
    }

    /// Idempotent ingestion of minute-tier buckets synced from an Outpost to a Hub.
    /// Guarantees zero double counting across retries, restarts, and overlapping sync batches:
    /// only the non-negative increase `new_delta - old_delta` is rolled up into `hour` and `day`.
    pub fn ingest_remote_buckets(
        &mut self,
        buckets: &[BucketRecord],
        now_ts: i64,
    ) -> Result<(usize, usize)> {
        if self.watermark_exceeded {
            self.dropped_samples += buckets.len() as u64;
            self.persist_meta();
            return Ok((0, 0));
        }
        let mut accepted = 0usize;
        let mut duplicates = 0usize;
        let tx = self.conn.transaction()?;
        for b in buckets {
            let existing: Option<(i64, i64)> = tx
                .query_row(
                    "SELECT delta_bytes, last_seq FROM telemetry_buckets
                     WHERE tier = 'minute'
                       AND outpost_instance_id = ?1
                       AND endpoint_id = ?2
                       AND protocol = ?3
                       AND authorization_id = ?4
                       AND direction = ?5
                       AND counter_epoch = ?6
                       AND bucket_ts = ?7",
                    params![
                        b.outpost_instance_id,
                        b.endpoint_id,
                        b.protocol,
                        b.authorization_id,
                        b.direction.as_str(),
                        b.counter_epoch as i64,
                        b.bucket_ts,
                    ],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;

            let (old_delta, is_dup) = match existing {
                Some((old_d, old_seq))
                    if b.last_seq <= old_seq as u64 && b.delta_bytes <= old_d as u64 =>
                {
                    (old_d as u64, true)
                }
                Some((old_d, _)) => (old_d as u64, false),
                None => (0, false),
            };
            if is_dup {
                duplicates += 1;
                continue;
            }

            let new_delta = b.delta_bytes.max(old_delta);
            let diff = new_delta.saturating_sub(old_delta);
            tx.execute(
                "INSERT INTO telemetry_buckets
                 (tier, outpost_instance_id, endpoint_id, protocol, authorization_id, direction, counter_epoch, bucket_ts,
                  delta_bytes, samples_observed, samples_expected, peak_rate_bps, gap_count, reset_count, last_seq)
                 VALUES ('minute', ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
                 ON CONFLICT(tier, outpost_instance_id, endpoint_id, protocol, authorization_id, direction, counter_epoch, bucket_ts)
                 DO UPDATE SET
                    delta_bytes = MAX(delta_bytes, excluded.delta_bytes),
                    samples_observed = MAX(samples_observed, excluded.samples_observed),
                    samples_expected = MAX(samples_expected, excluded.samples_expected),
                    peak_rate_bps = MAX(peak_rate_bps, excluded.peak_rate_bps),
                    gap_count = MAX(gap_count, excluded.gap_count),
                    reset_count = MAX(reset_count, excluded.reset_count),
                    last_seq = MAX(last_seq, excluded.last_seq)",
                params![
                    b.outpost_instance_id,
                    b.endpoint_id,
                    b.protocol,
                    b.authorization_id,
                    b.direction.as_str(),
                    b.counter_epoch as i64,
                    b.bucket_ts,
                    new_delta as i64,
                    b.samples_observed,
                    b.samples_expected,
                    b.peak_rate_bps,
                    b.gap_count,
                    b.reset_count,
                    b.last_seq as i64,
                ],
            )?;

            for (tier, res, exp_cap) in [
                ("hour", TelemetryResolution::Hour, 720u32),
                ("day", TelemetryResolution::Day, 17_280u32),
            ] {
                let bts = align_bucket(b.bucket_ts, res);
                tx.execute(
                    "INSERT INTO telemetry_buckets
                     (tier, outpost_instance_id, endpoint_id, protocol, authorization_id, direction, counter_epoch, bucket_ts,
                      delta_bytes, samples_observed, samples_expected, peak_rate_bps, gap_count, reset_count, last_seq)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)
                     ON CONFLICT(tier, outpost_instance_id, endpoint_id, protocol, authorization_id, direction, counter_epoch, bucket_ts)
                     DO UPDATE SET
                        delta_bytes = delta_bytes + excluded.delta_bytes,
                        samples_observed = samples_observed + excluded.samples_observed,
                        samples_expected = MIN(?11, samples_expected + 1),
                        peak_rate_bps = MAX(peak_rate_bps, excluded.peak_rate_bps),
                        gap_count = gap_count + excluded.gap_count,
                        reset_count = reset_count + excluded.reset_count,
                        last_seq = MAX(last_seq, excluded.last_seq)",
                    params![
                        tier,
                        b.outpost_instance_id,
                        b.endpoint_id,
                        b.protocol,
                        b.authorization_id,
                        b.direction.as_str(),
                        b.counter_epoch as i64,
                        bts,
                        diff as i64,
                        if old_delta == 0 { b.samples_observed } else { 0 },
                        exp_cap,
                        b.peak_rate_bps,
                        if old_delta == 0 { b.gap_count } else { 0 },
                        if old_delta == 0 { b.reset_count } else { 0 },
                        b.last_seq as i64,
                    ],
                )?;
            }
            accepted += 1;
        }
        tx.commit()?;
        if accepted > 0 {
            self.last_sample_ts = Some(now_ts);
            self.telemetry_revision += 1;
            self.persist_meta();
        }
        Ok((accepted, duplicates))
    }

    pub fn record_event(&mut self, ev: TelemetryEvent) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO telemetry_events
             (id, ts, severity, category, source, title, detail, endpoint_id, pair_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                ev.id,
                ev.ts,
                ev.severity,
                ev.category,
                ev.source,
                ev.title,
                ev.detail,
                ev.endpoint_id,
                ev.pair_id,
            ],
        )?;
        self.telemetry_revision += 1;
        self.persist_meta();
        Ok(())
    }

    pub fn list_events(&self, limit: usize) -> Result<Vec<TelemetryEvent>> {
        let cap = limit.clamp(1, 200) as i64;
        let mut stmt = self.conn.prepare(
            "SELECT id, ts, severity, category, source, title, detail, endpoint_id, pair_id
             FROM telemetry_events ORDER BY ts DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![cap], |r| {
            Ok(TelemetryEvent {
                id: r.get(0)?,
                ts: r.get(1)?,
                severity: r.get(2)?,
                category: r.get(3)?,
                source: r.get(4)?,
                title: r.get(5)?,
                detail: r.get(6)?,
                endpoint_id: r.get(7)?,
                pair_id: r.get(8)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Export minute buckets strictly scoped to a Hub's active Grant (`allowed_endpoints` & `allowed_authz`).
    pub fn export_for_grant(
        &self,
        allowed_endpoints: &BTreeSet<String>,
        allowed_authz: &BTreeSet<String>,
        since_seq: u64,
        limit: usize,
    ) -> Result<Vec<BucketRecord>> {
        if allowed_endpoints.is_empty() || allowed_authz.is_empty() {
            return Ok(Vec::new());
        }
        let cap = limit.clamp(1, MAX_FED_BATCH_BUCKETS);
        let mut stmt = self.conn.prepare(
            "SELECT outpost_instance_id, endpoint_id, protocol, authorization_id, direction,
                    counter_epoch, bucket_ts, delta_bytes, samples_observed, samples_expected,
                    peak_rate_bps, gap_count, reset_count, last_seq
             FROM telemetry_buckets
             WHERE tier = 'minute' AND last_seq > ?1
             ORDER BY last_seq ASC",
        )?;
        let rows = stmt.query_map(params![since_seq as i64], |r| {
            let dir_s: String = r.get(4)?;
            Ok(BucketRecord {
                outpost_instance_id: r.get(0)?,
                endpoint_id: r.get(1)?,
                protocol: r.get(2)?,
                authorization_id: r.get(3)?,
                direction: Direction::parse(&dir_s).unwrap_or(Direction::Upload),
                counter_epoch: r.get::<_, i64>(5)? as u64,
                bucket_ts: r.get(6)?,
                delta_bytes: r.get::<_, i64>(7)? as u64,
                samples_observed: r.get(8)?,
                samples_expected: r.get(9)?,
                peak_rate_bps: r.get(10)?,
                gap_count: r.get(11)?,
                reset_count: r.get(12)?,
                last_seq: r.get::<_, i64>(13)? as u64,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            let rec = row?;
            if allowed_endpoints.contains(&rec.endpoint_id)
                && allowed_authz.contains(&rec.authorization_id)
            {
                out.push(rec);
                if out.len() >= cap {
                    break;
                }
            }
        }
        Ok(out)
    }

    pub fn db_total_bytes(&self) -> u64 {
        let mut sum = 0u64;
        for suffix in ["", "-wal", "-shm"] {
            let p = PathBuf::from(format!("{}{suffix}", self.db_path.display()));
            if let Ok(m) = fs::metadata(&p) {
                sum += m.len();
            }
        }
        sum
    }

    /// Enforce 4-tier retention boundaries (1h raw, 24h minute, 30d hour, 365d day) and the 64 MiB disk cap.
    pub fn enforce_retention_and_budget(&mut self, now_ts: i64) -> Result<RetentionReport> {
        let raw_cutoff = now_ts - RAW_RETENTION_SECS;
        for ring in self.raw_ring.values_mut() {
            while ring.front().is_some_and(|p| p.ts < raw_cutoff) {
                ring.pop_front();
            }
        }
        self.raw_ring.retain(|_, v| !v.is_empty());

        let pruned_minute = self.conn.execute(
            "DELETE FROM telemetry_buckets WHERE tier = 'minute' AND bucket_ts < ?1",
            params![now_ts - MINUTE_RETENTION_SECS],
        )?;
        let pruned_hour = self.conn.execute(
            "DELETE FROM telemetry_buckets WHERE tier = 'hour' AND bucket_ts < ?1",
            params![now_ts - HOUR_RETENTION_SECS],
        )?;
        let pruned_day = self.conn.execute(
            "DELETE FROM telemetry_buckets WHERE tier = 'day' AND bucket_ts < ?1",
            params![now_ts - DAY_RETENTION_SECS],
        )?;
        let pruned_events = self.conn.execute(
            "DELETE FROM telemetry_events WHERE id NOT IN (SELECT id FROM telemetry_events ORDER BY ts DESC LIMIT ?1)",
            params![MAX_EVENTS_STORED as i64],
        )?;

        let mut watermark_pruned = 0usize;
        let mut total_bytes = self.db_total_bytes();
        if total_bytes > self.high_watermark_bytes {
            for tier in ["minute", "hour", "day"] {
                if total_bytes <= self.high_watermark_bytes {
                    break;
                }
                let deleted = self.conn.execute(
                    "DELETE FROM telemetry_buckets WHERE tier = ?1 AND bucket_ts <= (
                        SELECT bucket_ts FROM telemetry_buckets WHERE tier = ?1 ORDER BY bucket_ts ASC LIMIT 1 OFFSET 500
                    )",
                    params![tier],
                )?;
                watermark_pruned += deleted;
                let _ = self.conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
                total_bytes = self.db_total_bytes();
            }
            if total_bytes > self.high_watermark_bytes {
                let _ = self
                    .conn
                    .execute_batch("VACUUM; PRAGMA wal_checkpoint(TRUNCATE);");
                total_bytes = self.db_total_bytes();
            }
        }
        self.watermark_exceeded = total_bytes > self.max_storage_bytes;
        Ok(RetentionReport {
            pruned_minute,
            pruned_hour,
            pruned_day,
            pruned_events,
            watermark_pruned,
            total_bytes,
            watermark_exceeded: self.watermark_exceeded,
        })
    }

    pub fn storage_stats(&self) -> StorageStats {
        let count_tier = |tier: &str| -> u64 {
            self.conn
                .query_row(
                    "SELECT COUNT(*) FROM telemetry_buckets WHERE tier = ?1",
                    params![tier],
                    |r| r.get::<_, i64>(0),
                )
                .unwrap_or(0) as u64
        };
        let event_rows = self
            .conn
            .query_row("SELECT COUNT(*) FROM telemetry_events", [], |r| {
                r.get::<_, i64>(0)
            })
            .unwrap_or(0) as u64;
        StorageStats {
            db_path: self.db_path.display().to_string(),
            total_bytes: self.db_total_bytes(),
            max_storage_bytes: self.max_storage_bytes,
            watermark_exceeded: self.watermark_exceeded,
            dropped_samples: self.dropped_samples,
            telemetry_revision: self.telemetry_revision,
            last_sample_ts: self.last_sample_ts,
            raw_series_count: self.raw_ring.len(),
            minute_rows: count_tier("minute"),
            hour_rows: count_tier("hour"),
            day_rows: count_tier("day"),
            event_rows,
        }
    }

    /// Compute current live snapshot (rates from latest raw/minute window + cumulative 1h/24h/30d/365d).
    pub fn snapshot(&self, now_ts: i64, allowed_authz: Option<&BTreeSet<String>>) -> Result<Value> {
        let mut live_up_bps = 0.0f64;
        let mut live_down_bps = 0.0f64;
        let mut has_live = false;
        // (up_bps, down_bps, up_24h, down_24h, last_ts)
        let mut by_outpost: BTreeMap<String, (f64, f64, u64, u64, i64)> = BTreeMap::new();
        // (up_bps, down_bps, up_24h, down_24h, protocol, outpost_instance_id)
        let mut by_endpoint: BTreeMap<String, (f64, f64, u64, u64, String, String)> =
            BTreeMap::new();
        let mut by_protocol: BTreeMap<String, (f64, f64, u64, u64)> = BTreeMap::new();
        let mut by_authz: BTreeMap<String, (f64, f64, u64, u64)> = BTreeMap::new();

        // Live rate from raw_5s ring (for Outpost local) within last 20s
        for (k, ring) in &self.raw_ring {
            if let Some(allowed) = allowed_authz
                && !allowed.contains(&k.authorization_id)
            {
                continue;
            }
            if let Some(last) = ring.back()
                && now_ts - last.ts <= 20
                && let Some(rate) = last.rate_bps
            {
                has_live = true;
                let op = by_outpost
                    .entry(k.outpost_instance_id.clone())
                    .or_insert((0.0, 0.0, 0, 0, last.ts));
                op.4 = op.4.max(last.ts);
                let ep = by_endpoint.entry(k.endpoint_id.clone()).or_insert((
                    0.0,
                    0.0,
                    0,
                    0,
                    k.protocol.clone(),
                    k.outpost_instance_id.clone(),
                ));
                let pr = by_protocol.entry(k.protocol.clone()).or_default();
                let au = by_authz.entry(k.authorization_id.clone()).or_default();
                match k.direction {
                    Direction::Upload => {
                        live_up_bps += rate;
                        op.0 += rate;
                        ep.0 += rate;
                        pr.0 += rate;
                        au.0 += rate;
                    }
                    Direction::Download => {
                        live_down_bps += rate;
                        op.1 += rate;
                        ep.1 += rate;
                        pr.1 += rate;
                        au.1 += rate;
                    }
                }
            }
        }

        // Latest recent minute bucket rate per (outpost, endpoint, protocol, authz, dir) for Hub fallback
        type RecentKey = (String, String, String, String, Direction);
        let mut latest_recent: BTreeMap<RecentKey, (i64, f64)> = BTreeMap::new();

        // Cumulative windows from persisted tiers (1h from minute, 24h from minute, 30d from hour, 365d from day)
        let mut sum_window = |tier: &str,
                              since_ts: i64,
                              fill_breakdowns: bool|
         -> Result<(u64, u64)> {
            let mut stmt = self.conn.prepare(
                "SELECT outpost_instance_id, endpoint_id, protocol, authorization_id, direction, delta_bytes, peak_rate_bps, bucket_ts
                 FROM telemetry_buckets
                 WHERE tier = ?1 AND bucket_ts >= ?2",
            )?;
            let rows = stmt.query_map(params![tier, since_ts], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, i64>(5)? as u64,
                    r.get::<_, f64>(6)?,
                    r.get::<_, i64>(7)?,
                ))
            })?;
            let (mut up, mut down) = (0u64, 0u64);
            for r in rows {
                let (outpost_id, ep_id, proto, authz_id, dir_s, bytes, peak, bts) = r?;
                if let Some(allowed) = allowed_authz
                    && !allowed.contains(&authz_id)
                {
                    continue;
                }
                let dir = Direction::parse(&dir_s).unwrap_or(Direction::Upload);
                let is_recent = tier == "minute" && now_ts - bts <= 120;
                if is_recent && fill_breakdowns {
                    let key = (
                        outpost_id.clone(),
                        ep_id.clone(),
                        proto.clone(),
                        authz_id.clone(),
                        dir,
                    );
                    let rate = if peak > 0.0 {
                        peak
                    } else {
                        bytes as f64 / 60.0
                    };
                    match latest_recent.get_mut(&key) {
                        Some((prev_ts, prev_rate)) if bts > *prev_ts => {
                            *prev_ts = bts;
                            *prev_rate = rate;
                        }
                        None => {
                            latest_recent.insert(key, (bts, rate));
                        }
                        _ => {}
                    }
                }
                match dir {
                    Direction::Upload => {
                        up += bytes;
                        if fill_breakdowns {
                            let op = by_outpost
                                .entry(outpost_id.clone())
                                .or_insert((0.0, 0.0, 0, 0, bts));
                            op.2 += bytes;
                            op.4 = op.4.max(bts);
                            by_endpoint
                                .entry(ep_id)
                                .or_insert((0.0, 0.0, 0, 0, proto.clone(), outpost_id))
                                .2 += bytes;
                            by_protocol.entry(proto).or_default().2 += bytes;
                            by_authz.entry(authz_id).or_default().2 += bytes;
                        }
                    }
                    Direction::Download => {
                        down += bytes;
                        if fill_breakdowns {
                            let op = by_outpost
                                .entry(outpost_id.clone())
                                .or_insert((0.0, 0.0, 0, 0, bts));
                            op.3 += bytes;
                            op.4 = op.4.max(bts);
                            by_endpoint
                                .entry(ep_id)
                                .or_insert((0.0, 0.0, 0, 0, proto.clone(), outpost_id))
                                .3 += bytes;
                            by_protocol.entry(proto).or_default().3 += bytes;
                            by_authz.entry(authz_id).or_default().3 += bytes;
                        }
                    }
                }
            }
            Ok((up, down))
        };

        let (up_1h, down_1h) = sum_window("minute", now_ts - 3_600, false)?;
        let (up_24h, down_24h) = sum_window("minute", now_ts - MINUTE_RETENTION_SECS, true)?;
        let (up_30d, down_30d) = sum_window("hour", now_ts - HOUR_RETENTION_SECS, false)?;
        let (up_365d, down_365d) = sum_window("day", now_ts - DAY_RETENTION_SECS, false)?;

        // For Hub (which receives minute buckets rather than raw_5s), populate per-outpost/endpoint/protocol/authz
        // rates strictly from each series' latest recent minute bucket (no cross-outpost duplication).
        if !has_live && !latest_recent.is_empty() {
            for ((outpost_id, ep_id, proto, authz_id, dir), (bts, rate)) in latest_recent {
                if rate <= 0.0 {
                    continue;
                }
                has_live = true;
                let op = by_outpost
                    .entry(outpost_id.clone())
                    .or_insert((0.0, 0.0, 0, 0, bts));
                let ep =
                    by_endpoint
                        .entry(ep_id)
                        .or_insert((0.0, 0.0, 0, 0, proto.clone(), outpost_id));
                let pr = by_protocol.entry(proto).or_default();
                let au = by_authz.entry(authz_id).or_default();
                match dir {
                    Direction::Upload => {
                        live_up_bps += rate;
                        op.0 += rate;
                        ep.0 += rate;
                        pr.0 += rate;
                        au.0 += rate;
                    }
                    Direction::Download => {
                        live_down_bps += rate;
                        op.1 += rate;
                        ep.1 += rate;
                        pr.1 += rate;
                        au.1 += rate;
                    }
                }
            }
        }

        let freshness_secs = self.last_sample_ts.map(|ts| (now_ts - ts).max(0));
        let quality = match freshness_secs {
            None => TelemetryQuality::Missing,
            Some(age) if age > 60 => TelemetryQuality::Stale,
            Some(_) if self.watermark_exceeded => TelemetryQuality::Partial,
            Some(_) => TelemetryQuality::Measured,
        };

        Ok(json!({
            "schema_version": TELEMETRY_SCHEMA_VERSION,
            "telemetry_revision": self.telemetry_revision,
            "observed_at": utc_rfc3339(now_ts),
            "last_sample_at": self.last_sample_ts.map(utc_rfc3339),
            "freshness_secs": freshness_secs,
            "quality": quality.as_str(),
            "has_live_rate": has_live,
            "rates_bps": {
                "upload": if has_live { Some((live_up_bps * 100.0).round() / 100.0) } else { None },
                "download": if has_live { Some((live_down_bps * 100.0).round() / 100.0) } else { None },
            },
            "totals_bytes": {
                "1h": { "upload": up_1h, "download": down_1h, "total": up_1h + down_1h },
                "24h": { "upload": up_24h, "download": down_24h, "total": up_24h + down_24h },
                "30d": { "upload": up_30d, "download": down_30d, "total": up_30d + down_30d },
                "365d": { "upload": up_365d, "download": down_365d, "total": up_365d + down_365d },
            },
            "by_outpost": by_outpost.into_iter().map(|(id, (u_bps, d_bps, u_24, d_24, last_ts))| json!({
                "outpost_instance_id": id,
                "upload_bps": (u_bps * 100.0).round() / 100.0,
                "download_bps": (d_bps * 100.0).round() / 100.0,
                "upload_bytes_24h": u_24,
                "download_bytes_24h": d_24,
                "last_bucket_at": utc_rfc3339(last_ts),
            })).collect::<Vec<_>>(),
            "by_endpoint": by_endpoint.into_iter().map(|(id, (u_bps, d_bps, u_24, d_24, proto, outpost_id))| json!({
                "endpoint_id": id,
                "outpost_instance_id": outpost_id,
                "protocol": proto,
                "upload_bps": (u_bps * 100.0).round() / 100.0,
                "download_bps": (d_bps * 100.0).round() / 100.0,
                "upload_bytes_24h": u_24,
                "download_bytes_24h": d_24,
            })).collect::<Vec<_>>(),
            "by_protocol": by_protocol.into_iter().map(|(proto, (u_bps, d_bps, u_24, d_24))| json!({
                "protocol": proto,
                "upload_bps": (u_bps * 100.0).round() / 100.0,
                "download_bps": (d_bps * 100.0).round() / 100.0,
                "upload_bytes_24h": u_24,
                "download_bytes_24h": d_24,
            })).collect::<Vec<_>>(),
            "by_authorization": by_authz.into_iter().map(|(authz_id, (u_bps, d_bps, u_24, d_24))| json!({
                "authorization_id": authz_id,
                "upload_bps": (u_bps * 100.0).round() / 100.0,
                "download_bps": (d_bps * 100.0).round() / 100.0,
                "upload_bytes_24h": u_24,
                "download_bytes_24h": d_24,
            })).collect::<Vec<_>>(),
            "storage": self.storage_stats(),
        }))
    }

    /// Query bounded time-series points across any of the 4 tiers (`raw_5s`, `minute`, `hour`, `day`).
    /// Never truncates old points when exceeding `max_points`; instead performs full-window
    /// bounded downsampling preserving exact byte totals, peak rates, missing intervals,
    /// and true `measured_buckets / expected_buckets` coverage.
    pub fn query_series(
        &self,
        query: &TelemetrySeriesQuery,
        now_ts: i64,
        allowed_authz: Option<&BTreeSet<String>>,
    ) -> Result<Value> {
        let res = query.resolution.unwrap_or(TelemetryResolution::Minute);
        let to_ts = query.to_ts.unwrap_or(now_ts).min(now_ts + 60);
        let default_from = to_ts - res.max_retention_secs();
        let from_ts = query
            .from_ts
            .unwrap_or(default_from)
            .max(to_ts - res.max_retention_secs())
            .min(to_ts);
        let max_points = query
            .max_points
            .unwrap_or(MAX_QUERY_POINTS)
            .clamp(1, MAX_QUERY_POINTS);

        // Map bucket_ts -> (upload_bytes, download_bytes, peak_up_bps, peak_down_bps, has_gap, obs_count, expected_obs)
        type TimelineRow = (u64, u64, f64, f64, bool, u32, u32);
        let mut timeline: BTreeMap<i64, TimelineRow> = BTreeMap::new();

        if res == TelemetryResolution::Raw5s {
            for (k, ring) in &self.raw_ring {
                if let Some(op) = &query.outpost_instance_id
                    && &k.outpost_instance_id != op
                {
                    continue;
                }
                if let Some(ep) = &query.endpoint_id
                    && &k.endpoint_id != ep
                {
                    continue;
                }
                if let Some(pr) = &query.protocol
                    && &k.protocol != pr
                {
                    continue;
                }
                if let Some(au) = &query.authorization_id
                    && &k.authorization_id != au
                {
                    continue;
                }
                if let Some(allowed) = allowed_authz
                    && !allowed.contains(&k.authorization_id)
                {
                    continue;
                }
                for pt in ring {
                    if pt.ts < from_ts || pt.ts > to_ts {
                        continue;
                    }
                    let bts = align_bucket(pt.ts, TelemetryResolution::Raw5s);
                    let entry = timeline.entry(bts).or_insert((0, 0, 0.0, 0.0, false, 0, 0));
                    entry.6 += 1;
                    if pt.gap || pt.delta_bytes.is_none() {
                        entry.4 = true;
                    } else {
                        let d = pt.delta_bytes.unwrap_or(0);
                        let r = pt.rate_bps.unwrap_or(0.0);
                        match k.direction {
                            Direction::Upload => {
                                entry.0 += d;
                                entry.2 = entry.2.max(r);
                            }
                            Direction::Download => {
                                entry.1 += d;
                                entry.3 = entry.3.max(r);
                            }
                        }
                        entry.5 += 1;
                    }
                }
            }
        } else {
            let tier = res.as_str();
            let mut stmt = self.conn.prepare(
                "SELECT outpost_instance_id, endpoint_id, protocol, authorization_id, direction, bucket_ts,
                        delta_bytes, peak_rate_bps, samples_observed, samples_expected, gap_count
                 FROM telemetry_buckets
                 WHERE tier = ?1 AND bucket_ts >= ?2 AND bucket_ts <= ?3
                 ORDER BY bucket_ts ASC",
            )?;
            let rows = stmt.query_map(params![tier, from_ts, to_ts], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, i64>(5)?,
                    r.get::<_, i64>(6)? as u64,
                    r.get::<_, f64>(7)?,
                    r.get::<_, u32>(8)?,
                    r.get::<_, u32>(9)?,
                    r.get::<_, u32>(10)?,
                ))
            })?;
            for r in rows {
                let (
                    outpost_id,
                    ep_id,
                    proto,
                    authz_id,
                    dir_s,
                    bts,
                    bytes,
                    peak,
                    obs,
                    exp_obs,
                    gaps,
                ) = r?;
                if let Some(op) = &query.outpost_instance_id
                    && &outpost_id != op
                {
                    continue;
                }
                if let Some(ep) = &query.endpoint_id
                    && &ep_id != ep
                {
                    continue;
                }
                if let Some(pr) = &query.protocol
                    && &proto != pr
                {
                    continue;
                }
                if let Some(au) = &query.authorization_id
                    && &authz_id != au
                {
                    continue;
                }
                if let Some(allowed) = allowed_authz
                    && !allowed.contains(&authz_id)
                {
                    continue;
                }
                let entry = timeline.entry(bts).or_insert((0, 0, 0.0, 0.0, false, 0, 0));
                if gaps > 0 {
                    entry.4 = true;
                }
                match Direction::parse(&dir_s).unwrap_or(Direction::Upload) {
                    Direction::Upload => {
                        entry.0 += bytes;
                        entry.2 += peak;
                    }
                    Direction::Download => {
                        entry.1 += bytes;
                        entry.3 += peak;
                    }
                }
                entry.5 += obs;
                entry.6 += exp_obs.max(obs);
            }
        }

        let source_step = res.bucket_secs();
        let aligned_from = align_bucket(from_ts, res);
        let aligned_to = align_bucket(to_ts, res);
        let expected_buckets =
            (((aligned_to - aligned_from).max(0) / source_step) + 1).max(1) as usize;
        let measured_buckets = timeline.values().filter(|v| v.5 > 0).count();
        let missing_buckets = expected_buckets.saturating_sub(measured_buckets);
        let coverage = (measured_buckets as f64 / expected_buckets as f64).min(1.0);
        let points_before_downsample = timeline.len();

        // Compute explicit missing intervals across [aligned_from, aligned_to] so
        // callers never mistake silent outage/offline gaps for continuous zero traffic.
        let mut missing_intervals: Vec<Value> = Vec::new();
        {
            let mut cursor = aligned_from;
            for (&bts, row) in &timeline {
                if row.5 == 0 || bts < aligned_from || bts > aligned_to {
                    continue;
                }
                if bts > cursor {
                    let gap_end = bts - source_step;
                    let mb = (((gap_end - cursor) / source_step) + 1).max(1) as usize;
                    missing_intervals.push(json!({
                        "from_ts": cursor,
                        "to_ts": gap_end,
                        "from_at": utc_rfc3339(cursor),
                        "to_at": utc_rfc3339(gap_end),
                        "missing_buckets": mb,
                    }));
                }
                cursor = bts + source_step;
            }
            if cursor <= aligned_to {
                let mb = (((aligned_to - cursor) / source_step) + 1).max(1) as usize;
                missing_intervals.push(json!({
                    "from_ts": cursor,
                    "to_ts": aligned_to,
                    "from_at": utc_rfc3339(cursor),
                    "to_at": utc_rfc3339(aligned_to),
                    "missing_buckets": mb,
                }));
            }
        }

        let missing_sentinel = |ts: i64| -> Value {
            json!({
                "ts": ts,
                "at": utc_rfc3339(ts),
                "upload_bytes": Value::Null,
                "download_bytes": Value::Null,
                "upload_bps": Value::Null,
                "download_bps": Value::Null,
                "peak_upload_bps": Value::Null,
                "peak_download_bps": Value::Null,
                "gap": true,
                "quality": "missing",
                "observed_fraction": 0.0,
            })
        };

        let mut raw_interior_gaps = 0usize;
        {
            let mut prev_k: Option<i64> = None;
            for &k in timeline.keys() {
                if let Some(p) = prev_k
                    && k - p > source_step
                {
                    raw_interior_gaps += 1;
                }
                prev_k = Some(k);
            }
        }

        // Full-window bounded downsampling when raw buckets + interior gap-breakers
        // exceed `max_points`: preserves entire [from_ts, to_ts] range, exact byte
        // totals, peak rates, explicit missing gap-breakers, and partial coverage.
        let (downsampled, effective_bucket_secs, points): (bool, i64, Vec<Value>) =
            if points_before_downsample > max_points
                || (points_before_downsample + raw_interior_gaps > max_points && max_points >= 2)
            {
                let mut group_factor = (expected_buckets.div_ceil(max_points) as i64)
                    .max(points_before_downsample.div_ceil(max_points) as i64)
                    .max(2);
                // super_ts -> (up_bytes, down_bytes, peak_up_bps, peak_down_bps, has_gap, obs_sum, exp_obs_sum, measured_sub_count)
                type GroupedRow = (u64, u64, f64, f64, bool, u32, u32, u32);
                let build_grouped = |gf: i64| -> (i64, BTreeMap<i64, GroupedRow>, usize) {
                    let eff_step = source_step * gf;
                    let mut grouped: BTreeMap<i64, GroupedRow> = BTreeMap::new();
                    for (&bts, &(u_b, d_b, p_u, p_d, gap, obs, exp_obs)) in &timeline {
                        let sb_ts =
                            aligned_from + ((bts - aligned_from).max(0) / eff_step) * eff_step;
                        let e = grouped
                            .entry(sb_ts)
                            .or_insert((0, 0, 0.0, 0.0, false, 0, 0, 0));
                        e.0 += u_b;
                        e.1 += d_b;
                        e.2 = e.2.max(p_u);
                        e.3 = e.3.max(p_d);
                        if gap {
                            e.4 = true;
                        }
                        e.5 += obs;
                        e.6 += exp_obs;
                        if obs > 0 {
                            e.7 += 1;
                        }
                    }
                    let mut gaps = 0usize;
                    let mut prev_sb: Option<i64> = None;
                    for &sb in grouped.keys() {
                        if let Some(p) = prev_sb
                            && sb - p > eff_step
                        {
                            gaps += 1;
                        }
                        prev_sb = Some(sb);
                    }
                    (eff_step, grouped, gaps)
                };

                let (mut eff_step, mut grouped, mut interior_gaps) = build_grouped(group_factor);
                while grouped.len() + interior_gaps > max_points
                    && (group_factor as usize) < expected_buckets
                {
                    group_factor += 1;
                    let rebuilt = build_grouped(group_factor);
                    eff_step = rebuilt.0;
                    grouped = rebuilt.1;
                    interior_gaps = rebuilt.2;
                }

                let eff_step_f = eff_step as f64;
                let mut out: Vec<Value> = Vec::with_capacity(grouped.len() + interior_gaps);
                let mut prev_sb: Option<i64> = None;
                for (sb_ts, (u_b, d_b, p_u, p_d, gap, obs, exp_obs, sub_measured)) in grouped {
                    if let Some(p) = prev_sb
                        && sb_ts - p > eff_step
                        && out.len() + 1 < max_points
                    {
                        out.push(missing_sentinel(p + eff_step));
                    }
                    let measured = obs > 0;
                    let sample_incomplete = exp_obs > 0 && obs < exp_obs;
                    let partial = measured
                        && (gap || (sub_measured as i64) < group_factor || sample_incomplete);
                    let observed_fraction = if !measured {
                        0.0
                    } else {
                        let sub_frac = (sub_measured as f64 / group_factor as f64).min(1.0);
                        let sample_frac = if exp_obs > 0 {
                            (obs as f64 / exp_obs as f64).min(1.0)
                        } else {
                            1.0
                        };
                        ((sub_frac * sample_frac) * 1000.0).round() / 1000.0
                    };
                    let avg_u = u_b as f64 / eff_step_f;
                    let avg_d = d_b as f64 / eff_step_f;
                    out.push(json!({
                        "ts": sb_ts,
                        "at": utc_rfc3339(sb_ts),
                        "upload_bytes": if measured { Some(u_b) } else { None },
                        "download_bytes": if measured { Some(d_b) } else { None },
                        "upload_bps": if measured { Some((avg_u * 100.0).round() / 100.0) } else { None },
                        "download_bps": if measured { Some((avg_d * 100.0).round() / 100.0) } else { None },
                        "peak_upload_bps": if measured { Some((p_u.max(avg_u) * 100.0).round() / 100.0) } else { None },
                        "peak_download_bps": if measured { Some((p_d.max(avg_d) * 100.0).round() / 100.0) } else { None },
                        "gap": !measured || partial,
                        "quality": if !measured { "missing" } else if partial { "partial" } else { "measured" },
                        "observed_fraction": observed_fraction,
                        "observed_sub_buckets": sub_measured,
                        "expected_sub_buckets": group_factor,
                    }));
                    prev_sb = Some(sb_ts);
                }
                (true, eff_step, out)
            } else {
                let step_f = source_step as f64;
                let mut out: Vec<Value> = Vec::with_capacity(timeline.len() + raw_interior_gaps);
                let mut prev_ts: Option<i64> = None;
                for (bts, (u_b, d_b, p_u, p_d, gap, obs, exp_obs)) in timeline {
                    if let Some(p) = prev_ts
                        && bts - p > source_step
                        && out.len() + 1 < max_points
                    {
                        out.push(missing_sentinel(p + source_step));
                    }
                    let measured = obs > 0;
                    let sample_incomplete = exp_obs > 0 && obs < exp_obs;
                    let partial = measured && (gap || sample_incomplete);
                    let observed_fraction = if !measured {
                        0.0
                    } else if exp_obs > 0 {
                        ((obs as f64 / exp_obs as f64).min(1.0) * 1000.0).round() / 1000.0
                    } else if gap {
                        0.5
                    } else {
                        1.0
                    };
                    let avg_u = u_b as f64 / step_f;
                    let avg_d = d_b as f64 / step_f;
                    out.push(json!({
                        "ts": bts,
                        "at": utc_rfc3339(bts),
                        "upload_bytes": if measured { Some(u_b) } else { None },
                        "download_bytes": if measured { Some(d_b) } else { None },
                        "upload_bps": if measured { Some((avg_u * 100.0).round() / 100.0) } else { None },
                        "download_bps": if measured { Some((avg_d * 100.0).round() / 100.0) } else { None },
                        "peak_upload_bps": if measured { Some((p_u.max(avg_u) * 100.0).round() / 100.0) } else { None },
                        "peak_download_bps": if measured { Some((p_d.max(avg_d) * 100.0).round() / 100.0) } else { None },
                        "gap": !measured || partial,
                        "quality": if !measured { "missing" } else if partial { "partial" } else { "measured" },
                        "observed_fraction": observed_fraction,
                    }));
                    prev_ts = Some(bts);
                }
                (false, source_step, out)
            };

        let first_point_ts = points.first().and_then(|p| p["ts"].as_i64());
        let last_point_ts = points.last().and_then(|p| p["ts"].as_i64());

        Ok(json!({
            "schema_version": TELEMETRY_SCHEMA_VERSION,
            "telemetry_revision": self.telemetry_revision,
            "resolution": res.as_str(),
            "from_ts": from_ts,
            "to_ts": to_ts,
            "source_bucket_secs": source_step,
            "bucket_secs": effective_bucket_secs,
            "downsampled": downsampled,
            "points_before_downsample": points_before_downsample,
            "points_returned": points.len(),
            "measured_buckets": measured_buckets,
            "expected_buckets": expected_buckets,
            "missing_buckets": missing_buckets,
            "missing_intervals_count": missing_intervals.len(),
            "missing_intervals": missing_intervals,
            "first_point_ts": first_point_ts,
            "last_point_ts": last_point_ts,
            "coverage": (coverage * 1000.0).round() / 1000.0,
            "points": points,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn sample_key(ep: &str, proto: &str, authz: &str, dir: Direction, epoch: u64) -> SeriesKey {
        SeriesKey {
            outpost_instance_id: "outpost-1".into(),
            endpoint_id: ep.into(),
            protocol: proto.into(),
            authorization_id: authz.into(),
            direction: dir,
            counter_epoch: epoch,
        }
    }

    #[test]
    fn delta_engine_handles_baseline_monotonic_reset_and_epoch_change() {
        let mut engine = DeltaEngine::default();
        let k1 = sample_key("ep1", "hysteria2", "a1", Direction::Upload, 100);
        // First observation establishes baseline only (never treats cumulative counter as delta!)
        let o0 = engine.observe(&k1, 50_000, 10_000);
        assert!(o0.delta_bytes.is_none());
        assert!(!o0.reset);

        // Normal monotonic 5s tick -> exact 10,000 B / 5s = 2000 B/s
        let o1 = engine.observe(&k1, 60_000, 15_000);
        assert_eq!(o1.delta_bytes, Some(10_000));
        assert_eq!(o1.rate_bps, Some(2000.0));
        assert_eq!(o1.quality, TelemetryQuality::Measured);

        // Counter drop (wrap/reset) -> breaks baseline, no negative bytes, marks reset & gap
        let o2 = engine.observe(&k1, 500, 20_000);
        assert!(o2.delta_bytes.is_none());
        assert!(o2.reset && o2.gap);

        // Next sample after reset resumes cleanly from 500 -> 1500 = +1000 B
        let o3 = engine.observe(&k1, 1_500, 25_000);
        assert_eq!(o3.delta_bytes, Some(1_000));

        // Core restart with new epoch -> breaks baseline, marks reset & gap
        let k2 = sample_key("ep1", "hysteria2", "a1", Direction::Upload, 200);
        let o4 = engine.observe(&k2, 99_999, 30_000);
        assert!(o4.delta_bytes.is_none());
        assert!(o4.reset && o4.gap);
    }

    #[test]
    fn four_tier_virtual_clock_retention_and_idempotent_dedup() {
        let dir = tempdir().unwrap();
        let mut outpost_store =
            TelemetryStore::open(dir.path(), DEFAULT_MAX_STORAGE_BYTES).unwrap();
        let k = sample_key("ep1", "reality", "authz-1", Direction::Download, 1);

        let t0 = 1_760_000_000i64;
        // Baseline + 1000 B delta at t0
        outpost_store.ingest_local_sample(&k, 0, t0, 1_000).unwrap();
        outpost_store
            .ingest_local_sample(&k, 1_000, t0 + 5, 6_000)
            .unwrap();
        outpost_store
            .ingest_local_sample(&k, 2_500, t0 + 10, 11_000)
            .unwrap();

        // Export for Grant -> Hub ingest repeated 5 times MUST NOT double count!
        let hub_dir = tempdir().unwrap();
        let mut hub_store =
            TelemetryStore::open(hub_dir.path(), DEFAULT_MAX_STORAGE_BYTES).unwrap();
        let eps = BTreeSet::from(["ep1".to_string()]);
        let auths = BTreeSet::from(["authz-1".to_string()]);
        let exported = outpost_store
            .export_for_grant(&eps, &auths, 0, 100)
            .unwrap();
        assert_eq!(exported.len(), 1);
        assert_eq!(exported[0].delta_bytes, 2_500);

        let (acc1, dup1) = hub_store.ingest_remote_buckets(&exported, t0 + 15).unwrap();
        assert_eq!((acc1, dup1), (1, 0));
        for _ in 0..5 {
            let (acc_n, dup_n) = hub_store.ingest_remote_buckets(&exported, t0 + 20).unwrap();
            assert_eq!((acc_n, dup_n), (0, 1));
        }

        let snap = hub_store.snapshot(t0 + 20, Some(&auths)).unwrap();
        assert_eq!(snap["totals_bytes"]["24h"]["download"], 2_500);
        assert_eq!(snap["totals_bytes"]["30d"]["download"], 2_500);
        assert_eq!(snap["totals_bytes"]["365d"]["download"], 2_500);

        // Grant filter strictly excludes unauthorized authz-2
        let other_auths = BTreeSet::from(["authz-2".to_string()]);
        let empty = outpost_store
            .export_for_grant(&eps, &other_auths, 0, 100)
            .unwrap();
        assert!(empty.is_empty());

        // Virtual-clock 365-day retention boundaries:
        // After 25h: minute pruned, hour & day kept
        let r_25h = outpost_store
            .enforce_retention_and_budget(t0 + 25 * 3_600)
            .unwrap();
        assert_eq!(r_25h.pruned_minute, 1);
        assert_eq!(r_25h.pruned_hour, 0);
        assert_eq!(r_25h.pruned_day, 0);

        // After 31d: hour pruned, day kept
        let r_31d = outpost_store
            .enforce_retention_and_budget(t0 + 31 * 86_400)
            .unwrap();
        assert_eq!(r_31d.pruned_hour, 1);
        assert_eq!(r_31d.pruned_day, 0);

        // After 366d: day pruned
        let r_366d = outpost_store
            .enforce_retention_and_budget(t0 + 366 * 86_400)
            .unwrap();
        assert_eq!(r_366d.pruned_day, 1);
    }

    #[test]
    fn disk_budget_watermark_degrades_gracefully() {
        let dir = tempdir().unwrap();
        let mut store = TelemetryStore::open(dir.path(), 64 * 1024).unwrap();
        let base_ts = 1_760_000_000i64;
        for i in 0..800u64 {
            let k = sample_key("ep1", "hysteria2", &format!("a-{i}"), Direction::Upload, 1);
            store
                .ingest_local_sample(&k, 100, base_ts + (i as i64) * 60, (i + 1) * 1000)
                .unwrap();
            store
                .ingest_local_sample(
                    &k,
                    500,
                    base_ts + (i as i64) * 60 + 5,
                    (i + 1) * 1000 + 5000,
                )
                .unwrap();
        }
        let rep = store
            .enforce_retention_and_budget(base_ts + 900 * 60)
            .unwrap();
        assert!(rep.watermark_pruned > 0 || rep.watermark_exceeded);
    }

    #[test]
    fn p0_02_full_24h_minute_query_downsamples_without_truncating_first_half() {
        let dir = tempdir().unwrap();
        let mut store = TelemetryStore::open(dir.path(), DEFAULT_MAX_STORAGE_BYTES).unwrap();
        let start_ts = 1_760_000_040i64; // aligned to 60s
        let mut buckets = Vec::with_capacity(1440);
        let mut total_expected_bytes = 0u64;
        for m in 0..1440i64 {
            // Inject an explicit 10-minute missing outage gap at minutes 500..510
            if (500..510).contains(&m) {
                continue;
            }
            let bytes = if m == 120 { 600_000 } else { 6_000 }; // spike at minute 120 (first half!)
            total_expected_bytes += bytes;
            buckets.push(BucketRecord {
                outpost_instance_id: "outpost-1".into(),
                endpoint_id: "ep1".into(),
                protocol: "hysteria2".into(),
                authorization_id: "authz-1".into(),
                direction: Direction::Download,
                counter_epoch: 1,
                bucket_ts: start_ts + m * 60,
                delta_bytes: bytes,
                samples_observed: 12,
                samples_expected: 12,
                peak_rate_bps: bytes as f64 / 60.0,
                gap_count: 0,
                reset_count: 0,
                last_seq: (m + 1) as u64,
            });
        }
        let to_ts = start_ts + 1439 * 60;
        store.ingest_remote_buckets(&buckets, to_ts).unwrap();
        let res = store
            .query_series(
                &TelemetrySeriesQuery {
                    resolution: Some(TelemetryResolution::Minute),
                    from_ts: Some(start_ts),
                    to_ts: Some(to_ts),
                    max_points: Some(720),
                    ..Default::default()
                },
                to_ts,
                None,
            )
            .unwrap();

        assert_eq!(res["downsampled"], true);
        let pts = res["points"].as_array().unwrap();
        assert!(pts.len() <= 720, "bounded to <= max_points: {}", pts.len());
        // First half MUST NOT be truncated!
        assert_eq!(res["first_point_ts"].as_i64().unwrap(), start_ts);
        assert!(res["last_point_ts"].as_i64().unwrap() >= to_ts - 180);
        // Exact byte conservation across entire 24h window
        let sum_bytes: u64 = pts
            .iter()
            .filter_map(|p| p["download_bytes"].as_u64())
            .sum();
        assert_eq!(sum_bytes, total_expected_bytes);
        // Spike from minute 120 preserved in peak_download_bps
        let max_peak = pts
            .iter()
            .filter_map(|p| p["peak_download_bps"].as_f64())
            .fold(0.0f64, f64::max);
        assert!(
            max_peak >= 9999.0,
            "expected spike preserved, got {max_peak}"
        );
        // True coverage = 1430 / 1440 ≈ 0.993 (not distorted by downsampling)
        assert_eq!(res["measured_buckets"].as_u64().unwrap(), 1430);
        assert_eq!(res["expected_buckets"].as_u64().unwrap(), 1440);
        let cov = res["coverage"].as_f64().unwrap();
        assert!((cov - 0.993).abs() < 0.002, "unexpected coverage {cov}");
    }

    #[test]
    fn p0_01_snapshot_splits_asymmetric_outpost_bytes_and_rates_without_duplication() {
        let dir = tempdir().unwrap();
        let mut store = TelemetryStore::open(dir.path(), DEFAULT_MAX_STORAGE_BYTES).unwrap();
        let now_ts = 1_760_100_000i64;
        let bts = align_bucket(now_ts - 60, TelemetryResolution::Minute);
        let b_o1 = vec![BucketRecord {
            outpost_instance_id: "outpost-alpha".into(),
            endpoint_id: "ep-a".into(),
            protocol: "hysteria2".into(),
            authorization_id: "authz-1".into(),
            direction: Direction::Download,
            counter_epoch: 1,
            bucket_ts: bts,
            delta_bytes: 100_000,
            samples_observed: 12,
            samples_expected: 12,
            peak_rate_bps: 2_000.0,
            gap_count: 0,
            reset_count: 0,
            last_seq: 1,
        }];
        let b_o2 = vec![BucketRecord {
            outpost_instance_id: "outpost-beta".into(),
            endpoint_id: "ep-b".into(),
            protocol: "vless-reality".into(),
            authorization_id: "authz-1".into(),
            direction: Direction::Download,
            counter_epoch: 1,
            bucket_ts: bts,
            delta_bytes: 300_000,
            samples_observed: 12,
            samples_expected: 12,
            peak_rate_bps: 6_000.0,
            gap_count: 0,
            reset_count: 0,
            last_seq: 1,
        }];
        store.ingest_remote_buckets(&b_o1, now_ts).unwrap();
        store.ingest_remote_buckets(&b_o2, now_ts).unwrap();

        let snap = store.snapshot(now_ts, None).unwrap();
        assert_eq!(
            snap["totals_bytes"]["24h"]["download"].as_u64().unwrap(),
            400_000
        );
        let by_op = snap["by_outpost"].as_array().unwrap();
        assert_eq!(by_op.len(), 2);
        let alpha = by_op
            .iter()
            .find(|x| x["outpost_instance_id"] == "outpost-alpha")
            .unwrap();
        let beta = by_op
            .iter()
            .find(|x| x["outpost_instance_id"] == "outpost-beta")
            .unwrap();
        assert_eq!(alpha["download_bytes_24h"].as_u64().unwrap(), 100_000);
        assert_eq!(beta["download_bytes_24h"].as_u64().unwrap(), 300_000);
        assert_eq!(alpha["download_bps"].as_f64().unwrap(), 2_000.0);
        assert_eq!(beta["download_bps"].as_f64().unwrap(), 6_000.0);
    }

    #[test]
    fn r03_explicit_missing_intervals_gap_breakers_partial_vs_zero() {
        let dir = tempdir().unwrap();
        let mut store = TelemetryStore::open(dir.path(), DEFAULT_MAX_STORAGE_BYTES).unwrap();
        let start_ts = 1_760_200_020i64; // aligned to 60s (1760200020 % 60 == 0)
        assert_eq!(start_ts % 60, 0);

        // Build a 120-minute window:
        // - m=0..20: full measured traffic (6000 B/min)
        // - m=20..25: true measured ZERO traffic (0 B/min, 12/12 samples)
        // - m=25..30: PARTIAL bucket (6/12 samples, 3000 B/min, gap_count=1 -> MUST keep real value!)
        // - m=30..90: 60-minute COMPLETE OUTAGE GAP (no rows -> MUST emit missing_interval + null sentinel!)
        // - m=90..120: resumed full measured traffic (12000 B/min)
        let mut buckets = Vec::new();
        let mut expected_total_bytes = 0u64;
        for m in 0..120i64 {
            if (30..90).contains(&m) {
                continue;
            }
            let (bytes, obs, exp, gaps) = if m < 20 {
                (6_000, 12, 12, 0)
            } else if m < 25 {
                (0, 12, 12, 0)
            } else if m < 30 {
                (3_000, 6, 12, 1)
            } else {
                (12_000, 12, 12, 0)
            };
            expected_total_bytes += bytes;
            buckets.push(BucketRecord {
                outpost_instance_id: "outpost-1".into(),
                endpoint_id: "ep1".into(),
                protocol: "hysteria2".into(),
                authorization_id: "authz-1".into(),
                direction: Direction::Download,
                counter_epoch: 1,
                bucket_ts: start_ts + m * 60,
                delta_bytes: bytes,
                samples_observed: obs,
                samples_expected: exp,
                peak_rate_bps: bytes as f64 / 60.0,
                gap_count: gaps,
                reset_count: 0,
                last_seq: (m + 1) as u64,
            });
        }
        let to_ts = start_ts + 119 * 60;
        store.ingest_remote_buckets(&buckets, to_ts).unwrap();

        let res = store
            .query_series(
                &TelemetrySeriesQuery {
                    resolution: Some(TelemetryResolution::Minute),
                    from_ts: Some(start_ts),
                    to_ts: Some(to_ts),
                    max_points: Some(720),
                    ..Default::default()
                },
                to_ts,
                None,
            )
            .unwrap();

        assert_eq!(res["expected_buckets"].as_u64().unwrap(), 120);
        assert_eq!(res["measured_buckets"].as_u64().unwrap(), 60);
        assert_eq!(res["missing_buckets"].as_u64().unwrap(), 60);
        assert_eq!(res["missing_intervals_count"].as_u64().unwrap(), 1);
        let mi = res["missing_intervals"].as_array().unwrap();
        assert_eq!(mi.len(), 1);
        assert_eq!(mi[0]["from_ts"].as_i64().unwrap(), start_ts + 30 * 60);
        assert_eq!(mi[0]["to_ts"].as_i64().unwrap(), start_ts + 89 * 60);
        assert_eq!(mi[0]["missing_buckets"].as_u64().unwrap(), 60);

        let pts = res["points"].as_array().unwrap();
        // Explicit null gap-breaker sentinel MUST appear at start_ts + 30*60
        let gap_pt = pts
            .iter()
            .find(|p| p["quality"] == "missing")
            .expect("explicit missing gap-breaker point must be emitted");
        assert_eq!(gap_pt["ts"].as_i64().unwrap(), start_ts + 30 * 60);
        assert!(gap_pt["download_bps"].is_null());
        assert!(gap_pt["upload_bps"].is_null());
        assert_eq!(gap_pt["observed_fraction"].as_f64().unwrap(), 0.0);

        // True zero traffic bucket MUST remain measured with 0.0 bps (NOT null, NOT missing!)
        let zero_pt = pts
            .iter()
            .find(|p| p["ts"].as_i64() == Some(start_ts + 22 * 60))
            .unwrap();
        assert_eq!(zero_pt["quality"], "measured");
        assert_eq!(zero_pt["download_bps"].as_f64().unwrap(), 0.0);
        assert_eq!(zero_pt["observed_fraction"].as_f64().unwrap(), 1.0);

        // Partial bucket MUST keep its real measured bytes & rate AND observed_fraction = 0.5!
        let partial_pt = pts
            .iter()
            .find(|p| p["ts"].as_i64() == Some(start_ts + 27 * 60))
            .unwrap();
        assert_eq!(partial_pt["quality"], "partial");
        assert_eq!(partial_pt["download_bytes"].as_u64().unwrap(), 3_000);
        assert_eq!(partial_pt["download_bps"].as_f64().unwrap(), 50.0);
        assert_eq!(partial_pt["observed_fraction"].as_f64().unwrap(), 0.5);

        // Exact byte conservation across all non-null points
        let sum_bytes: u64 = pts
            .iter()
            .filter_map(|p| p["download_bytes"].as_u64())
            .sum();
        assert_eq!(sum_bytes, expected_total_bytes);
    }
}
