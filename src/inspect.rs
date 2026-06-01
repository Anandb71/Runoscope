use std::{
    collections::BTreeMap,
    fs::File,
    io::{BufReader, Read},
    path::Path,
};

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::{
    agent::AgentInfo,
    git,
    trace::{self, CaptureInfo, RiskLevel, TraceEvent, TraceHeader},
};

#[derive(Debug, Clone, Serialize)]
pub struct TraceSummary {
    pub trace_path: String,
    pub schema_version: Option<String>,
    pub run_id: Option<String>,
    pub mode: Option<String>,
    pub command: Vec<String>,
    pub agent: AgentInfo,
    pub capture: CaptureInfo,
    pub started_at: Option<DateTime<Utc>>,
    pub ended_at: Option<DateTime<Utc>>,
    pub duration_ms: Option<i64>,
    pub event_count: usize,
    pub risk_count: usize,
    pub high_risk_count: usize,
    pub critical_risk_count: usize,
    pub exit_code: Option<i64>,
    pub timed_out: bool,
    pub changed_files: Vec<String>,
    pub kind_counts: BTreeMap<String, usize>,
    pub final_event_hash: Option<String>,
    pub trace_file_sha256: String,
    pub hash_chain_valid: bool,
}

#[derive(Debug, Clone)]
pub struct GateOptions {
    pub max_risks: Option<usize>,
    pub max_high: usize,
    pub max_critical: usize,
    pub require_exit_zero: bool,
    pub allow_timeout: bool,
}

pub fn print_summary(path: &Path, json: bool) -> Result<()> {
    let summary = summarize_trace(path)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&summary)?);
    } else {
        print_human_summary(&summary);
    }
    Ok(())
}

pub fn verify(path: &Path, json: bool) -> Result<()> {
    let summary = summarize_trace(path)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&summary)?);
    } else {
        println!("trace: {}", summary.trace_path);
        println!("hash chain: valid");
        println!(
            "receipt: {}",
            summary
                .final_event_hash
                .as_deref()
                .unwrap_or("missing-final-event")
        );
        println!("file sha256: {}", summary.trace_file_sha256);
        println!("events: {}", summary.event_count);
        println!("risks: {}", summary.risk_count);
    }
    Ok(())
}

pub fn gate(path: &Path, options: GateOptions) -> Result<()> {
    let summary = summarize_trace(path)?;
    let mut failures = Vec::new();

    if let Some(max_risks) = options.max_risks
        && summary.risk_count > max_risks
    {
        failures.push(format!(
            "risk count {} exceeds max {}",
            summary.risk_count, max_risks
        ));
    }
    if summary.high_risk_count > options.max_high {
        failures.push(format!(
            "high-risk count {} exceeds max {}",
            summary.high_risk_count, options.max_high
        ));
    }
    if summary.critical_risk_count > options.max_critical {
        failures.push(format!(
            "critical-risk count {} exceeds max {}",
            summary.critical_risk_count, options.max_critical
        ));
    }
    if options.require_exit_zero && summary.exit_code != Some(0) {
        failures.push(format!(
            "exit code is {}, expected 0",
            summary
                .exit_code
                .map(|code| code.to_string())
                .unwrap_or_else(|| "n/a".to_string())
        ));
    }
    if !options.allow_timeout && summary.timed_out {
        failures.push("trace contains a timed-out process".to_string());
    }

    if failures.is_empty() {
        println!(
            "gate: pass (events {}, risks {}, high {}, critical {})",
            summary.event_count,
            summary.risk_count,
            summary.high_risk_count,
            summary.critical_risk_count
        );
        return Ok(());
    }

    for failure in &failures {
        eprintln!("gate: {failure}");
    }
    anyhow::bail!("trace gate failed with {} failure(s)", failures.len())
}

pub fn summarize_trace(path: &Path) -> Result<TraceSummary> {
    let events = trace::read_trace(path)?;
    trace::verify_hash_chain(&events)?;
    let file_hash = file_sha256(path)?;
    let header = trace::header(&events);
    Ok(build_summary(path, &events, header, file_hash))
}

fn build_summary(
    path: &Path,
    events: &[TraceEvent],
    header: Option<TraceHeader>,
    file_hash: String,
) -> TraceSummary {
    let mut kind_counts = BTreeMap::new();
    let mut risk_count = 0;
    let mut high_risk_count = 0;
    let mut critical_risk_count = 0;
    let mut exit_code = None;
    let mut timed_out = false;
    let mut changed_files = Vec::new();

    for event in events {
        *kind_counts.entry(event.kind.clone()).or_insert(0) += 1;
        risk_count += event.risks.len();
        high_risk_count += event
            .risks
            .iter()
            .filter(|risk| risk.level >= RiskLevel::High)
            .count();
        critical_risk_count += event
            .risks
            .iter()
            .filter(|risk| risk.level >= RiskLevel::Critical)
            .count();
        if event.kind == "process.exit" || event.kind == "mcp.proxy.exit" {
            exit_code = event.data.get("code").and_then(|value| value.as_i64());
            timed_out |= event
                .data
                .get("timed_out")
                .and_then(|value| value.as_bool())
                .unwrap_or(false);
        }
        if event.kind == "git.status.after"
            && let Some(status) = event
                .data
                .get("status_short")
                .and_then(|value| value.as_str())
        {
            changed_files = git::changed_files_from_status(status);
        }
    }

    let first_event_at = events.first().map(|event| event.timestamp);
    let last_event_at = events.last().map(|event| event.timestamp);
    let duration_ms = match (first_event_at, last_event_at) {
        (Some(first), Some(last)) => Some((last - first).num_milliseconds()),
        _ => None,
    };

    let (schema_version, run_id, mode, command, agent, capture, started_at) = match header {
        Some(header) => (
            Some(header.schema_version),
            Some(header.run_id.to_string()),
            Some(format!("{:?}", header.mode)),
            header.command,
            header.agent,
            header.capture,
            Some(header.started_at),
        ),
        None => (
            None,
            None,
            None,
            Vec::new(),
            AgentInfo::default(),
            CaptureInfo::default(),
            first_event_at,
        ),
    };

    TraceSummary {
        trace_path: path.display().to_string(),
        schema_version,
        run_id,
        mode,
        command,
        agent,
        capture,
        started_at,
        ended_at: last_event_at,
        duration_ms,
        event_count: events.len(),
        risk_count,
        high_risk_count,
        critical_risk_count,
        exit_code,
        timed_out,
        changed_files,
        kind_counts,
        final_event_hash: trace::final_hash(events).map(str::to_string),
        trace_file_sha256: file_hash,
        hash_chain_valid: true,
    }
}

fn print_human_summary(summary: &TraceSummary) {
    println!("trace: {}", summary.trace_path);
    if let Some(run_id) = &summary.run_id {
        println!("run: {run_id}");
    }
    println!("agent: {}", summary.agent.display_name);
    println!("capture: {:?}", summary.capture.mode);
    if !summary.command.is_empty() {
        println!("command: {}", summary.command.join(" "));
    }
    println!("events: {}", summary.event_count);
    println!(
        "risks: {} (high: {}, critical: {})",
        summary.risk_count, summary.high_risk_count, summary.critical_risk_count
    );
    println!(
        "exit: {}",
        summary
            .exit_code
            .map(|code| code.to_string())
            .unwrap_or_else(|| "n/a".to_string())
    );
    println!("timed out: {}", summary.timed_out);
    println!(
        "final event hash: {}",
        summary
            .final_event_hash
            .as_deref()
            .unwrap_or("missing-final-event")
    );
    println!("file sha256: {}", summary.trace_file_sha256);
}

fn file_sha256(path: &Path) -> Result<String> {
    let file = File::open(path).with_context(|| format!("failed to open {}", path.display()))?;
    let mut reader = BufReader::new(file);
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 16 * 1024];
    loop {
        let read = reader
            .read(&mut buffer)
            .with_context(|| format!("failed to read {}", path.display()))?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(format!("sha256:{}", hex::encode(hasher.finalize())))
}
