use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

use anyhow::{Context, Result};

use crate::{
    git,
    trace::{self, RiskLevel, TraceEvent},
};

pub fn diff(left: &Path, right: &Path) -> Result<()> {
    let left_events = trace::read_trace(left)?;
    let right_events = trace::read_trace(right)?;
    trace::verify_hash_chain(&left_events).context("left trace hash chain failed")?;
    trace::verify_hash_chain(&right_events).context("right trace hash chain failed")?;
    let left_summary = Summary::from_events(&left_events);
    let right_summary = Summary::from_events(&right_events);

    println!("Runoscope diff");
    println!("left:  {}", left.display());
    println!("right: {}", right.display());
    println!();
    print_delta(
        "events",
        left_summary.event_count,
        right_summary.event_count,
    );
    print_delta("risks", left_summary.risk_count, right_summary.risk_count);
    print_delta(
        "high risks",
        left_summary.high_risk_count,
        right_summary.high_risk_count,
    );
    println!(
        "exit: {} -> {}",
        display_exit(left_summary.exit_code),
        display_exit(right_summary.exit_code)
    );
    println!();
    println!("changed files");
    for line in set_delta(&left_summary.changed_files, &right_summary.changed_files) {
        println!("{line}");
    }
    println!();
    println!("event kinds");
    for kind in left_summary
        .kind_counts
        .keys()
        .chain(right_summary.kind_counts.keys())
        .collect::<BTreeSet<_>>()
    {
        let left = left_summary.kind_counts.get(kind).copied().unwrap_or(0);
        let right = right_summary.kind_counts.get(kind).copied().unwrap_or(0);
        if left != right {
            println!("  {kind}: {left} -> {right}");
        }
    }
    Ok(())
}

#[derive(Debug)]
struct Summary {
    event_count: usize,
    risk_count: usize,
    high_risk_count: usize,
    exit_code: Option<i64>,
    changed_files: BTreeSet<String>,
    kind_counts: BTreeMap<String, usize>,
}

impl Summary {
    fn from_events(events: &[TraceEvent]) -> Self {
        let mut risk_count = 0;
        let mut high_risk_count = 0;
        let mut exit_code = None;
        let mut changed_files = BTreeSet::new();
        let mut kind_counts = BTreeMap::new();
        for event in events {
            *kind_counts.entry(event.kind.clone()).or_insert(0) += 1;
            risk_count += event.risks.len();
            high_risk_count += event
                .risks
                .iter()
                .filter(|risk| risk.level >= RiskLevel::High)
                .count();
            if event.kind == "process.exit" {
                exit_code = event.data.get("code").and_then(|value| value.as_i64());
            }
            if event.kind == "git.status.after" {
                if let Some(status) = event
                    .data
                    .get("status_short")
                    .and_then(|value| value.as_str())
                {
                    changed_files.extend(git::changed_files_from_status(status));
                }
            }
        }
        Self {
            event_count: events.len(),
            risk_count,
            high_risk_count,
            exit_code,
            changed_files,
            kind_counts,
        }
    }
}

fn print_delta(name: &str, left: usize, right: usize) {
    let sign = if right >= left { "+" } else { "" };
    println!(
        "{name}: {left} -> {right} ({sign}{})",
        right as isize - left as isize
    );
}

fn display_exit(exit: Option<i64>) -> String {
    exit.map(|code| code.to_string())
        .unwrap_or_else(|| "n/a".to_string())
}

fn set_delta(left: &BTreeSet<String>, right: &BTreeSet<String>) -> Vec<String> {
    let mut lines = Vec::new();
    for item in left.difference(right) {
        lines.push(format!("  - {item}"));
    }
    for item in right.difference(left) {
        lines.push(format!("  + {item}"));
    }
    for item in left.intersection(right) {
        lines.push(format!("    {item}"));
    }
    if lines.is_empty() {
        lines.push("  no changed files captured".to_string());
    }
    lines
}
