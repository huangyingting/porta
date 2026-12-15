//! Append-only, tamper-evident SHA-256 hash-chained audit log of administrative
//! changes, sign-ins and tunnel connections, stored as rotated JSON lines.

use parking_lot::Mutex;
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use time::OffsetDateTime;

use crate::ops::metrics::Metrics;

const MAX_BYTES: u64 = 10 << 20;
const KEEP_ROTATED: usize = 5;
const MAX_RECENT: usize = 1000;
const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Who performed an audited action.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Actor {
    /// `token` (break-glass), `admin`, `sso`, `client` or `system`.
    pub kind: &'static str,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub name: String,
}

impl Actor {
    pub fn system() -> Self {
        Self {
            kind: "system",
            id: String::new(),
            name: String::new(),
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct AuditEvent {
    #[serde(with = "time::serde::rfc3339")]
    pub time: OffsetDateTime,
    pub actor: Actor,
    /// For example `client.update`, `admin.sign_in` or `tunnel.connect`.
    pub action: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub target: String,
    /// `ok`, `denied` or `failed`.
    pub outcome: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    #[serde(skip_serializing_if = "serde_json::Value::is_null")]
    pub detail: serde_json::Value,
}

impl AuditEvent {
    pub fn new(actor: Actor, action: impl Into<String>, target: impl Into<String>) -> Self {
        Self {
            time: OffsetDateTime::now_utc(),
            actor,
            action: action.into(),
            target: target.into(),
            outcome: "ok",
            address: None,
            detail: serde_json::Value::Null,
        }
    }

    pub fn outcome(mut self, outcome: &'static str) -> Self {
        self.outcome = outcome;
        self
    }

    pub fn address(mut self, address: Option<impl ToString>) -> Self {
        self.address = address.map(|address| address.to_string());
        self
    }

    pub fn detail(mut self, detail: serde_json::Value) -> Self {
        self.detail = detail;
        self
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AuditVerification {
    pub valid: bool,
    pub verified_events: u64,
    pub legacy_events: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_seq: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_seq: Option<u64>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub latest_hash: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

struct ChainWriter {
    file: Option<File>,
    next_seq: u64,
    prev_hash: String,
}

pub struct AuditLog {
    path: PathBuf,
    writer: Mutex<ChainWriter>,
    metrics: parking_lot::RwLock<Option<Arc<Metrics>>>,
}

fn compute_entry_hash(seq: u64, prev_hash: &str, payload_json: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(seq.to_string().as_bytes());
    hasher.update(b"\n");
    hasher.update(prev_hash.as_bytes());
    hasher.update(b"\n");
    hasher.update(payload_json.as_bytes());
    hex::encode(hasher.finalize())
}

fn canonical_payload_for_hash(value: &serde_json::Value) -> Option<String> {
    let mut map = value.as_object()?.clone();
    map.remove("seq");
    map.remove("prev_hash");
    map.remove("entry_hash");
    serde_json::to_string(&serde_json::Value::Object(map)).ok()
}

fn load_tail_chain_state(path: &Path) -> std::io::Result<(u64, String)> {
    for candidate in
        std::iter::once(path.to_path_buf()).chain((1..=KEEP_ROTATED).map(|idx| rotated(path, idx)))
    {
        let file = match File::open(&candidate) {
            Ok(file) => file,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err),
        };
        let lines: Vec<String> = BufReader::new(file)
            .lines()
            .collect::<std::io::Result<Vec<_>>>()?
            .into_iter()
            .filter(|l| !l.trim().is_empty())
            .collect();
        for line in lines.iter().rev() {
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(line) {
                if let (Some(seq), Some(hash)) = (
                    val.get("seq").and_then(serde_json::Value::as_u64),
                    val.get("entry_hash").and_then(serde_json::Value::as_str),
                ) {
                    if seq > 0 && hash.len() == 64 {
                        return Ok((seq.saturating_add(1), hash.to_owned()));
                    }
                }
            }
        }
    }
    Ok((1, GENESIS_HASH.to_owned()))
}

impl AuditLog {
    pub fn open(path: impl Into<PathBuf>) -> std::io::Result<Self> {
        let path = path.into();
        let file = open_append(&path)?;
        let (next_seq, prev_hash) = load_tail_chain_state(&path)?;
        Ok(Self {
            path,
            writer: Mutex::new(ChainWriter {
                file: Some(file),
                next_seq,
                prev_hash,
            }),
            metrics: parking_lot::RwLock::new(None),
        })
    }

    pub fn set_metrics(&self, metrics: Arc<Metrics>) {
        *self.metrics.write() = Some(metrics);
    }

    /// Appends `event` with a continuous SHA-256 hash chain (`seq`, `prev_hash`, `entry_hash`).
    /// Failures are logged and counted in `porta_audit_write_failures_total`.
    pub fn record(&self, event: AuditEvent) {
        let base_value = match serde_json::to_value(&event) {
            Ok(v) => v,
            Err(error) => {
                tracing::error!(%error, "could not encode an audit event");
                if let Some(m) = self.metrics.read().as_ref() {
                    m.audit_write_failed();
                }
                return;
            }
        };
        let Some(canonical) = canonical_payload_for_hash(&base_value) else {
            return;
        };
        let mut writer = self.writer.lock();
        let seq = writer.next_seq;
        let prev_hash = writer.prev_hash.clone();
        let entry_hash = compute_entry_hash(seq, &prev_hash, &canonical);

        let mut obj = base_value.as_object().cloned().unwrap_or_default();
        obj.insert("seq".into(), serde_json::json!(seq));
        obj.insert("prev_hash".into(), serde_json::json!(prev_hash));
        obj.insert("entry_hash".into(), serde_json::json!(entry_hash));
        let mut line = match serde_json::to_vec(&serde_json::Value::Object(obj)) {
            Ok(line) => line,
            Err(error) => {
                tracing::error!(%error, "could not serialize chained audit event");
                if let Some(m) = self.metrics.read().as_ref() {
                    m.audit_write_failed();
                }
                return;
            }
        };
        line.push(b'\n');
        match self.append(&mut writer.file, &line) {
            Ok(()) => {
                writer.next_seq = seq.saturating_add(1);
                writer.prev_hash = entry_hash;
            }
            Err(error) => {
                tracing::error!(%error, path = %self.path.display(), "could not write the audit log");
                if let Some(m) = self.metrics.read().as_ref() {
                    m.audit_write_failed();
                }
            }
        }
    }

    /// Verifies the SHA-256 hash chain across all retained rotated and active audit
    /// log files without holding the write lock across disk I/O.
    /// Detects byte tampering, broken links, prefix-stripping downgrades, missing
    /// genesis when unrotated, live tail truncation / forgery against the running
    /// process head, and non-`NotFound` file access errors.
    pub fn verify_chain(&self) -> AuditVerification {
        let (expected_head_seq, expected_head_hash) = {
            let guard = self.writer.lock();
            (guard.next_seq.saturating_sub(1), guard.prev_hash.clone())
        };
        let rotated_eviction_possible = rotated(&self.path, KEEP_ROTATED).exists();

        let mut verified_events = 0u64;
        let mut legacy_events = 0u64;
        let mut first_seq: Option<u64> = None;
        let mut last_seq: Option<u64> = None;
        let mut expected_prev: Option<String> = None;
        let mut matched_live_head = expected_head_seq == 0;

        for path in (1..=KEEP_ROTATED)
            .rev()
            .map(|index| rotated(&self.path, index))
            .chain(std::iter::once(self.path.clone()))
        {
            let file = match File::open(&path) {
                Ok(file) => file,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => {
                    return AuditVerification {
                        valid: false,
                        verified_events,
                        legacy_events,
                        first_seq,
                        last_seq,
                        latest_hash: expected_prev.unwrap_or_default(),
                        error: Some(format!("could not open {}: {err}", path.display())),
                    };
                }
            };
            for (line_no, raw) in BufReader::new(file).lines().enumerate() {
                let Ok(line) = raw else {
                    return AuditVerification {
                        valid: false,
                        verified_events,
                        legacy_events,
                        first_seq,
                        last_seq,
                        latest_hash: expected_prev.unwrap_or_default(),
                        error: Some(format!("I/O error reading audit log line {}", line_no + 1)),
                    };
                };
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let Ok(value) = serde_json::from_str::<serde_json::Value>(trimmed) else {
                    return AuditVerification {
                        valid: false,
                        verified_events,
                        legacy_events,
                        first_seq,
                        last_seq,
                        latest_hash: expected_prev.unwrap_or_default(),
                        error: Some(format!("malformed JSON at line {}", line_no + 1)),
                    };
                };
                let seq = value.get("seq").and_then(serde_json::Value::as_u64);
                let prev = value.get("prev_hash").and_then(serde_json::Value::as_str);
                let hash = value.get("entry_hash").and_then(serde_json::Value::as_str);
                match (seq, prev, hash) {
                    (None, None, None) if verified_events == 0 => {
                        legacy_events = legacy_events.saturating_add(1);
                    }
                    (Some(seq), Some(prev), Some(hash)) => {
                        if seq == 0 {
                            return AuditVerification {
                                valid: false,
                                verified_events,
                                legacy_events,
                                first_seq,
                                last_seq,
                                latest_hash: expected_prev.unwrap_or_default(),
                                error: Some("invalid seq 0 in audit chain".into()),
                            };
                        }
                        if first_seq.is_none() {
                            if (legacy_events > 0 || !rotated_eviction_possible)
                                && (seq != 1 || prev != GENESIS_HASH)
                            {
                                return AuditVerification {
                                    valid: false,
                                    verified_events,
                                    legacy_events,
                                    first_seq,
                                    last_seq,
                                    latest_hash: expected_prev.unwrap_or_default(),
                                    error: Some(format!(
                                        "audit chain prefix missing or stripped: expected seq 1 with genesis hash, found seq {seq}"
                                    )),
                                };
                            }
                            if seq == 1 && prev != GENESIS_HASH {
                                return AuditVerification {
                                    valid: false,
                                    verified_events,
                                    legacy_events,
                                    first_seq,
                                    last_seq,
                                    latest_hash: expected_prev.unwrap_or_default(),
                                    error: Some("seq 1 does not link to genesis hash".into()),
                                };
                            }
                        }
                        if let Some(prev_seq) = last_seq {
                            if seq != prev_seq.saturating_add(1) {
                                return AuditVerification {
                                    valid: false,
                                    verified_events,
                                    legacy_events,
                                    first_seq,
                                    last_seq,
                                    latest_hash: expected_prev.unwrap_or_default(),
                                    error: Some(format!(
                                        "sequence discontinuity: expected {}, found {seq}",
                                        prev_seq.saturating_add(1)
                                    )),
                                };
                            }
                        }
                        if let Some(exp) = &expected_prev {
                            if prev != exp {
                                return AuditVerification {
                                    valid: false,
                                    verified_events,
                                    legacy_events,
                                    first_seq,
                                    last_seq,
                                    latest_hash: exp.clone(),
                                    error: Some(format!(
                                        "broken hash link at seq {seq}: prev_hash mismatch"
                                    )),
                                };
                            }
                        }
                        let Some(canonical) = canonical_payload_for_hash(&value) else {
                            return AuditVerification {
                                valid: false,
                                verified_events,
                                legacy_events,
                                first_seq,
                                last_seq,
                                latest_hash: expected_prev.unwrap_or_default(),
                                error: Some(format!("invalid object at seq {seq}")),
                            };
                        };
                        let recomputed = compute_entry_hash(seq, prev, &canonical);
                        if recomputed != hash {
                            return AuditVerification {
                                valid: false,
                                verified_events,
                                legacy_events,
                                first_seq,
                                last_seq,
                                latest_hash: expected_prev.unwrap_or_default(),
                                error: Some(format!("entry_hash tamper detected at seq {seq}")),
                            };
                        }
                        if seq == expected_head_seq && hash == expected_head_hash {
                            matched_live_head = true;
                        }
                        if first_seq.is_none() {
                            first_seq = Some(seq);
                        }
                        last_seq = Some(seq);
                        expected_prev = Some(hash.to_owned());
                        verified_events = verified_events.saturating_add(1);
                    }
                    _ => {
                        return AuditVerification {
                            valid: false,
                            verified_events,
                            legacy_events,
                            first_seq,
                            last_seq,
                            latest_hash: expected_prev.unwrap_or_default(),
                            error: Some(format!(
                                "missing or partial hash-chain fields at line {}",
                                line_no + 1
                            )),
                        };
                    }
                }
            }
        }

        if !matched_live_head {
            return AuditVerification {
                valid: false,
                verified_events,
                legacy_events,
                first_seq,
                last_seq,
                latest_hash: expected_prev.unwrap_or_default(),
                error: Some(format!(
                    "live audit head seq {expected_head_seq} missing or replaced on disk (possible truncation or forgery)"
                )),
            };
        }

        AuditVerification {
            valid: true,
            verified_events,
            legacy_events,
            first_seq,
            last_seq,
            latest_hash: expected_prev.unwrap_or_default(),
            error: None,
        }
    }

    fn append(&self, file: &mut Option<File>, line: &[u8]) -> std::io::Result<()> {
        let size = std::fs::metadata(&self.path).map_or(0, |metadata| metadata.len());
        let mut rotated_any = false;
        if size + line.len() as u64 > MAX_BYTES {
            if let Some(existing) = file.take() {
                let _ = existing.sync_all();
            }
            for index in (1..KEEP_ROTATED).rev() {
                let from = rotated(&self.path, index);
                if from.exists() {
                    std::fs::rename(&from, rotated(&self.path, index + 1))?;
                }
            }
            std::fs::rename(&self.path, rotated(&self.path, 1))?;
            rotated_any = true;
        }
        if file.is_none() {
            *file = Some(open_append(&self.path)?);
            if rotated_any {
                let parent = match self.path.parent() {
                    Some(p) if !p.as_os_str().is_empty() => p,
                    _ => Path::new("."),
                };
                if let Ok(dir) = File::open(parent) {
                    let _ = dir.sync_all();
                }
            }
        }
        let current = file.as_mut().expect("audit log is open");
        current.write_all(line)?;
        current.flush()?;
        current.sync_data()
    }

    /// The newest `limit` events, newest first.
    pub fn recent(&self, limit: usize) -> Vec<serde_json::Value> {
        let limit = limit.clamp(1, MAX_RECENT);
        let mut events = Vec::new();
        for path in std::iter::once(self.path.clone())
            .chain((1..=KEEP_ROTATED).map(|index| rotated(&self.path, index)))
        {
            let Ok(file) = File::open(&path) else {
                continue;
            };
            let mut lines = BufReader::new(file)
                .lines()
                .map_while(Result::ok)
                .filter_map(|line| serde_json::from_str::<serde_json::Value>(&line).ok())
                .collect::<Vec<_>>();
            lines.reverse();
            events.extend(lines);
            if events.len() >= limit {
                break;
            }
        }
        events.truncate(limit);
        events
    }

    /// Every retained event, oldest first, as JSON lines.
    pub fn export(&self) -> Vec<u8> {
        let _writer = self.writer.lock();
        let mut output = Vec::new();
        for index in (1..=KEEP_ROTATED).rev() {
            if let Ok(data) = std::fs::read(rotated(&self.path, index)) {
                output.extend_from_slice(&data);
            }
        }
        if let Ok(data) = std::fs::read(&self.path) {
            output.extend_from_slice(&data);
        }
        output
    }
}

fn rotated(path: &Path, index: usize) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(format!(".{index}"));
    PathBuf::from(name)
}

fn open_append(path: &Path) -> std::io::Result<File> {
    OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn events_append_read_back_newest_first_and_export_in_order() {
        let directory = tempfile::tempdir().unwrap();
        let log = AuditLog::open(directory.path().join("audit.log")).unwrap();
        let admin = Actor {
            kind: "admin",
            id: "a1".into(),
            name: "alice".into(),
        };
        log.record(AuditEvent::new(admin.clone(), "client.create", "c1"));
        log.record(
            AuditEvent::new(admin, "client.delete", "c1")
                .outcome("denied")
                .address(Some("192.0.2.1"))
                .detail(serde_json::json!({"status": 403})),
        );
        let recent = log.recent(10);
        assert_eq!(recent.len(), 2);
        assert_eq!(recent[0]["action"], "client.delete");
        assert_eq!(recent[0]["outcome"], "denied");
        assert_eq!(recent[0]["actor"]["name"], "alice");
        assert_eq!(recent[0]["address"], "192.0.2.1");
        assert_eq!(recent[1]["action"], "client.create");
        let export = String::from_utf8(log.export()).unwrap();
        assert!(export.find("client.create").unwrap() < export.find("client.delete").unwrap());
        assert_eq!(
            std::fs::metadata(directory.path().join("audit.log"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        let verification = log.verify_chain();
        assert!(verification.valid, "{verification:?}");
        assert_eq!(verification.verified_events, 2);
        assert_eq!(verification.first_seq, Some(1));
        assert_eq!(verification.last_seq, Some(2));

        // Tampering with a single byte must fail verification.
        let path = directory.path().join("audit.log");
        let orig = std::fs::read_to_string(&path).unwrap();
        let tampered = orig.replace("client.delete", "client.update");
        std::fs::write(&path, tampered).unwrap();
        let bad = log.verify_chain();
        assert!(!bad.valid);
        assert!(bad.error.unwrap().contains("tamper"));

        // Stripping chain fields from seq 1 (prefix downgrade) must fail verification.
        let lines: Vec<&str> = orig.lines().collect();
        let mut first_val: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
        first_val.as_object_mut().unwrap().remove("seq");
        first_val.as_object_mut().unwrap().remove("prev_hash");
        first_val.as_object_mut().unwrap().remove("entry_hash");
        std::fs::write(&path, format!("{}\n{}\n", first_val, lines[1])).unwrap();
        let stripped = log.verify_chain();
        assert!(!stripped.valid);
        assert!(stripped.error.unwrap().contains("prefix"));

        // Truncating the live head (dropping seq 2) must fail verification.
        std::fs::write(&path, format!("{}\n", lines[0])).unwrap();
        let truncated = log.verify_chain();
        assert!(!truncated.valid);
        assert!(truncated.error.unwrap().contains("truncation"));
    }

    #[test]
    fn hash_chain_continues_across_rotation_and_reopen() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("audit.log");
        let admin = Actor {
            kind: "admin",
            id: "a1".into(),
            name: "alice".into(),
        };

        let log1 = AuditLog::open(&path).unwrap();
        log1.record(AuditEvent::new(admin.clone(), "client.create", "c1"));
        log1.record(AuditEvent::new(admin.clone(), "client.update", "c1"));
        drop(log1);

        // Simulate rotation: move audit.log -> audit.log.1 and reopen fresh audit.log.
        std::fs::rename(&path, rotated(&path, 1)).unwrap();
        let log2 = AuditLog::open(&path).unwrap();
        log2.record(AuditEvent::new(admin, "client.delete", "c1"));

        let verify = log2.verify_chain();
        assert!(verify.valid, "{verify:?}");
        assert_eq!(verify.verified_events, 3);
        assert_eq!(verify.first_seq, Some(1));
        assert_eq!(verify.last_seq, Some(3));
    }

    use std::os::unix::fs::PermissionsExt;
}
