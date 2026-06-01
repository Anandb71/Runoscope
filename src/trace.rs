use std::{
    fs::{File, OpenOptions},
    io::{BufRead, BufReader, BufWriter, Write},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::agent::AgentInfo;
use crate::policy::PolicySnapshot;

pub const SCHEMA_VERSION: &str = "runo.trace.v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraceHeader {
    pub schema_version: String,
    pub run_id: Uuid,
    pub runoscope_version: String,
    pub mode: TraceMode,
    pub started_at: DateTime<Utc>,
    pub cwd: String,
    pub repo_root: Option<String>,
    pub command: Vec<String>,
    #[serde(default)]
    pub agent: AgentInfo,
    #[serde(default)]
    pub capture: CaptureInfo,
    pub policy: PolicySnapshot,
    pub host_os: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CaptureInfo {
    pub mode: CaptureMode,
    pub stdin: String,
    pub stdout: String,
    pub stderr: String,
    pub terminal: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum CaptureMode {
    Pipes,
    Pty,
}

impl Default for CaptureInfo {
    fn default() -> Self {
        Self {
            mode: CaptureMode::Pipes,
            stdin: "inherited".to_string(),
            stdout: "piped".to_string(),
            stderr: "piped".to_string(),
            terminal: None,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum TraceMode {
    Record,
    Guard,
    McpProxy,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraceEvent {
    pub seq: u64,
    pub timestamp: DateTime<Utc>,
    pub kind: String,
    pub data: Value,
    pub risks: Vec<Risk>,
    pub prev_hash: String,
    pub hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Risk {
    pub level: RiskLevel,
    pub code: String,
    pub message: String,
    pub evidence: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum RiskLevel {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Risk {
    pub fn new(
        level: RiskLevel,
        code: impl Into<String>,
        message: impl Into<String>,
        evidence: Option<String>,
    ) -> Self {
        Self {
            level,
            code: code.into(),
            message: message.into(),
            evidence,
        }
    }
}

pub struct TraceWriter {
    writer: BufWriter<File>,
    seq: u64,
    prev_hash: String,
}

impl TraceWriter {
    pub fn create(path: impl AsRef<Path>, header: TraceHeader) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("failed to create {}", parent.display()))?;
        }
        let file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&path)
            .with_context(|| format!("failed to open trace {}", path.display()))?;
        let mut trace = Self {
            writer: BufWriter::new(file),
            seq: 0,
            prev_hash: "genesis".to_string(),
        };
        trace.event("trace.header", serde_json::to_value(header)?, Vec::new())?;
        Ok(trace)
    }

    pub fn event(&mut self, kind: impl Into<String>, data: Value, risks: Vec<Risk>) -> Result<()> {
        self.seq += 1;
        let kind = kind.into();
        let timestamp = Utc::now();
        let hash = hash_event(self.seq, timestamp, &kind, &data, &risks, &self.prev_hash)?;
        let event = TraceEvent {
            seq: self.seq,
            timestamp,
            kind,
            data,
            risks,
            prev_hash: self.prev_hash.clone(),
            hash: hash.clone(),
        };
        serde_json::to_writer(&mut self.writer, &event).context("failed to write trace event")?;
        self.writer.write_all(b"\n")?;
        self.writer.flush()?;
        self.prev_hash = hash;
        Ok(())
    }
}

pub fn read_trace(path: impl AsRef<Path>) -> Result<Vec<TraceEvent>> {
    let path = path.as_ref();
    let file = File::open(path).with_context(|| format!("failed to open {}", path.display()))?;
    let reader = BufReader::new(file);
    let mut events = Vec::new();
    for (idx, line) in reader.lines().enumerate() {
        let line = line.with_context(|| format!("failed to read line {}", idx + 1))?;
        if line.trim().is_empty() {
            continue;
        }
        let event = serde_json::from_str::<TraceEvent>(&line)
            .with_context(|| format!("invalid trace JSON at line {}", idx + 1))?;
        events.push(event);
    }
    Ok(events)
}

pub fn header(events: &[TraceEvent]) -> Option<TraceHeader> {
    events
        .iter()
        .find(|event| event.kind == "trace.header")
        .and_then(|event| serde_json::from_value(event.data.clone()).ok())
}

pub fn default_trace_path(prefix: &str, run_id: Uuid) -> PathBuf {
    PathBuf::from(".runoscope")
        .join("runs")
        .join(format!("{prefix}-{run_id}.runo.jsonl"))
}

pub fn verify_hash_chain(events: &[TraceEvent]) -> Result<()> {
    let mut prev = "genesis".to_string();
    for event in events {
        if event.prev_hash != prev {
            anyhow::bail!(
                "hash chain break at seq {}: expected prev {}, got {}",
                event.seq,
                prev,
                event.prev_hash
            );
        }
        let expected = hash_event(
            event.seq,
            event.timestamp,
            &event.kind,
            &event.data,
            &event.risks,
            &event.prev_hash,
        )?;
        if event.hash != expected {
            anyhow::bail!(
                "hash mismatch at seq {}: expected {}, got {}",
                event.seq,
                expected,
                event.hash
            );
        }
        prev = event.hash.clone();
    }
    Ok(())
}

pub fn final_hash(events: &[TraceEvent]) -> Option<&str> {
    events.last().map(|event| event.hash.as_str())
}

fn hash_event(
    seq: u64,
    timestamp: DateTime<Utc>,
    kind: &str,
    data: &Value,
    risks: &[Risk],
    prev_hash: &str,
) -> Result<String> {
    let payload = json!({
        "seq": seq,
        "timestamp": timestamp,
        "kind": kind,
        "data": data,
        "risks": risks,
        "prev_hash": prev_hash,
    });
    let bytes = serde_json::to_vec(&payload)?;
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    Ok(format!("sha256:{}", hex::encode(hasher.finalize())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::Policy;

    #[test]
    fn writes_and_verifies_hash_chain() {
        let run_id = Uuid::new_v4();
        let path = std::env::temp_dir().join(format!("runoscope-{run_id}.runo.jsonl"));
        let header = TraceHeader {
            schema_version: SCHEMA_VERSION.to_string(),
            run_id,
            runoscope_version: "test".to_string(),
            mode: TraceMode::Record,
            started_at: Utc::now(),
            cwd: ".".to_string(),
            repo_root: None,
            command: vec!["echo".to_string(), "hello".to_string()],
            agent: AgentInfo::default(),
            capture: CaptureInfo::default(),
            policy: Policy::default().snapshot(),
            host_os: "test".to_string(),
        };
        let mut writer = TraceWriter::create(&path, header).expect("trace writer");
        writer
            .event("process.stdout", json!({ "line": "hello" }), Vec::new())
            .expect("event write");
        drop(writer);

        let events = read_trace(&path).expect("trace read");
        verify_hash_chain(&events).expect("hash chain verifies");
        assert_eq!(events.len(), 2);
        let _ = std::fs::remove_file(path);
    }
}
