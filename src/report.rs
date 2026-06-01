use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result};
use serde_json::Value;

use crate::{
    git,
    trace::{self, RiskLevel, TraceEvent},
};

pub fn render_report(trace_path: &Path, output: Option<&PathBuf>) -> Result<PathBuf> {
    let events = trace::read_trace(trace_path)?;
    trace::verify_hash_chain(&events)?;
    let header = trace::header(&events).context("trace is missing trace.header event")?;
    let summary = summarize(&events);
    let output = output
        .cloned()
        .unwrap_or_else(|| default_report_path(trace_path));
    if let Some(parent) = output.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }
    std::fs::write(&output, html(&header, &summary, &events))
        .with_context(|| format!("failed to write {}", output.display()))?;
    Ok(output)
}

#[derive(Debug)]
struct Summary {
    event_count: usize,
    risk_count: usize,
    high_risk_count: usize,
    critical_risk_count: usize,
    exit_code: Option<i64>,
    timed_out: bool,
    duration_ms: Option<i64>,
    changed_files: Vec<String>,
    kind_counts: BTreeMap<String, usize>,
    final_hash: Option<String>,
}

fn summarize(events: &[TraceEvent]) -> Summary {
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
            exit_code = event.data.get("code").and_then(Value::as_i64);
            timed_out |= event
                .data
                .get("timed_out")
                .and_then(Value::as_bool)
                .unwrap_or(false);
        }
        if event.kind == "git.status.after"
            && let Some(status) = event.data.get("status_short").and_then(Value::as_str)
        {
            changed_files = git::changed_files_from_status(status);
        }
    }

    Summary {
        event_count: events.len(),
        risk_count,
        high_risk_count,
        critical_risk_count,
        exit_code,
        timed_out,
        duration_ms: match (events.first(), events.last()) {
            (Some(first), Some(last)) => {
                Some((last.timestamp - first.timestamp).num_milliseconds())
            }
            _ => None,
        },
        changed_files,
        kind_counts,
        final_hash: trace::final_hash(events).map(str::to_string),
    }
}

fn html(header: &crate::trace::TraceHeader, summary: &Summary, events: &[TraceEvent]) -> String {
    let command = header.command.join(" ");
    let risk_class = if summary.high_risk_count > 0 {
        "bad"
    } else if summary.risk_count > 0 {
        "warn"
    } else {
        "good"
    };
    let duration = summary
        .duration_ms
        .map(|value| format!("{value} ms"))
        .unwrap_or_else(|| "n/a".to_string());
    let final_hash = summary
        .final_hash
        .as_deref()
        .unwrap_or("missing-final-event");
    let timeout = if summary.timed_out { "yes" } else { "no" };
    let capture = format!("{:?}", header.capture.mode);

    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Runoscope Trace {run_id}</title>
<style>
:root {{ color-scheme: dark; --bg:#080b10; --panel:#111722; --panel2:#0d131d; --text:#e8eef7; --muted:#93a4b8; --line:#243244; --good:#55d37a; --warn:#f0b84b; --bad:#ff6b6b; --accent:#77b7ff; }}
* {{ box-sizing:border-box; }}
body {{ margin:0; font:14px/1.5 ui-sans-serif, system-ui, -apple-system, Segoe UI, sans-serif; background:radial-gradient(circle at top left,#132033 0,#080b10 34rem); color:var(--text); }}
header {{ padding:34px max(24px, calc((100vw - 1160px) / 2)); border-bottom:1px solid var(--line); }}
main {{ max-width:1160px; margin:0 auto; padding:24px; }}
h1 {{ margin:0 0 8px; font-size:34px; letter-spacing:0; }}
h2 {{ margin:28px 0 12px; font-size:18px; }}
code, pre {{ font-family: ui-monospace, SFMono-Regular, Consolas, monospace; }}
.muted {{ color:var(--muted); }}
.grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(170px,1fr)); gap:12px; }}
.metric {{ border:1px solid var(--line); background:linear-gradient(180deg,var(--panel),var(--panel2)); border-radius:8px; padding:14px; }}
.metric strong {{ display:block; font-size:24px; }}
.badge {{ display:inline-flex; align-items:center; border:1px solid var(--line); border-radius:999px; padding:2px 8px; margin:2px; color:var(--muted); background:#0a1018; }}
.good {{ color:var(--good); }} .warn {{ color:var(--warn); }} .bad {{ color:var(--bad); }}
.toolbar {{ position:sticky; top:0; z-index:2; display:flex; gap:10px; align-items:center; padding:12px 0; background:rgba(8,11,16,.94); backdrop-filter:blur(12px); }}
.toolbar input[type=search] {{ width:min(460px,100%); background:#0b111a; color:var(--text); border:1px solid var(--line); border-radius:8px; padding:9px 10px; }}
.toolbar label {{ color:var(--muted); }}
.event {{ border:1px solid var(--line); border-radius:8px; margin:10px 0; overflow:hidden; background:var(--panel); }}
.event[open] {{ border-color:#3a5678; }}
.event summary {{ cursor:pointer; padding:10px 12px; display:flex; gap:12px; align-items:center; }}
.event pre {{ margin:0; padding:12px; border-top:1px solid var(--line); overflow:auto; max-height:420px; white-space:pre-wrap; }}
.seq {{ color:var(--muted); width:56px; flex:0 0 auto; }}
.kind {{ color:var(--accent); font-weight:600; }}
.risk {{ border-top:1px solid var(--line); padding:8px 12px; }}
.receipt {{ overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }}
ul {{ margin-top:8px; }}
</style>
</head>
<body>
<header>
  <h1>Runoscope Trace</h1>
  <div class="muted">run <code>{run_id}</code> / {started_at} / {agent}</div>
  <p><code>{command}</code></p>
</header>
<main>
  <section class="grid">
    <div class="metric"><span class="muted">Mode</span><strong>{mode:?}</strong></div>
    <div class="metric"><span class="muted">Agent</span><strong>{agent}</strong></div>
    <div class="metric"><span class="muted">Capture</span><strong>{capture}</strong></div>
    <div class="metric"><span class="muted">Events</span><strong>{events}</strong></div>
    <div class="metric"><span class="muted">Risks</span><strong class="{risk_class}">{risks}</strong></div>
    <div class="metric"><span class="muted">Critical</span><strong class="{critical_class}">{critical}</strong></div>
    <div class="metric"><span class="muted">Exit</span><strong>{exit}</strong></div>
    <div class="metric"><span class="muted">Timed Out</span><strong class="{timeout_class}">{timeout}</strong></div>
    <div class="metric"><span class="muted">Duration</span><strong>{duration}</strong></div>
  </section>
  <h2>Receipt</h2>
  <p class="receipt"><code>{final_hash}</code></p>
  <h2>Changed Files</h2>
  {changed_files}
  <h2>Event Mix</h2>
  {kind_counts}
  <h2>Timeline</h2>
  <div class="toolbar">
    <input id="q" type="search" placeholder="Filter timeline by kind, risk, or JSON payload">
    <label><input id="riskOnly" type="checkbox"> only events with risks</label>
  </div>
  {timeline}
</main>
<script>
const q = document.getElementById('q');
const riskOnly = document.getElementById('riskOnly');
const events = Array.from(document.querySelectorAll('.event'));
function applyFilters() {{
  const needle = q.value.toLowerCase();
  const onlyRisk = riskOnly.checked;
  for (const event of events) {{
    const matchesText = !needle || event.textContent.toLowerCase().includes(needle);
    const matchesRisk = !onlyRisk || event.dataset.risk === 'true';
    event.style.display = matchesText && matchesRisk ? '' : 'none';
  }}
}}
q.addEventListener('input', applyFilters);
riskOnly.addEventListener('change', applyFilters);
</script>
</body>
</html>"#,
        run_id = header.run_id,
        started_at = escape(&header.started_at.to_rfc3339()),
        agent = escape(&header.agent.display_name),
        command = escape(&command),
        mode = header.mode,
        capture = escape(&capture),
        events = summary.event_count,
        risk_class = risk_class,
        risks = summary.risk_count,
        critical_class = if summary.critical_risk_count > 0 {
            "bad"
        } else {
            "good"
        },
        critical = summary.critical_risk_count,
        exit = summary
            .exit_code
            .map(|code| code.to_string())
            .unwrap_or_else(|| "n/a".to_string()),
        timeout = timeout,
        timeout_class = if summary.timed_out { "bad" } else { "good" },
        duration = escape(&duration),
        final_hash = escape(final_hash),
        changed_files = list(&summary.changed_files),
        kind_counts = kind_counts(&summary.kind_counts),
        timeline = timeline(events),
    )
}

fn timeline(events: &[TraceEvent]) -> String {
    events
        .iter()
        .map(|event| {
            let has_risk = !event.risks.is_empty();
            let risk = if event.risks.is_empty() {
                String::new()
            } else {
                format!(
                    r#"<div class="risk">{}</div>"#,
                    event
                        .risks
                        .iter()
                        .map(|risk| format!(
                            r#"<span class="badge {class}">{level:?}: {code}</span> {message}"#,
                            class = risk_class_for_level(risk.level),
                            level = risk.level,
                            code = escape(&risk.code),
                            message = escape(&risk.message),
                        ))
                        .collect::<Vec<_>>()
                        .join("<br>")
                )
            };
            format!(
                r#"<details class="event" data-risk="{has_risk}"><summary><span class="seq">#{seq}</span><span class="kind">{kind}</span><span class="muted">{time}</span></summary><pre>{data}</pre>{risk}</details>"#,
                has_risk = has_risk,
                seq = event.seq,
                kind = escape(&event.kind),
                time = escape(&event.timestamp.to_rfc3339()),
                data = escape(&pretty_json(&event.data)),
                risk = risk,
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn kind_counts(counts: &BTreeMap<String, usize>) -> String {
    let items = counts
        .iter()
        .map(|(kind, count)| format!("<li><code>{}</code>: {}</li>", escape(kind), count))
        .collect::<Vec<_>>()
        .join("");
    format!("<ul>{items}</ul>")
}

fn list(items: &[String]) -> String {
    if items.is_empty() {
        return r#"<p class="muted">No changed files captured.</p>"#.to_string();
    }
    format!(
        "<ul>{}</ul>",
        items
            .iter()
            .map(|item| format!("<li><code>{}</code></li>", escape(item)))
            .collect::<Vec<_>>()
            .join("")
    )
}

fn pretty_json(value: &Value) -> String {
    serde_json::to_string_pretty(value).unwrap_or_else(|_| value.to_string())
}

fn risk_class_for_level(level: RiskLevel) -> &'static str {
    match level {
        RiskLevel::Info | RiskLevel::Low => "good",
        RiskLevel::Medium => "warn",
        RiskLevel::High | RiskLevel::Critical => "bad",
    }
}

fn default_report_path(trace_path: &Path) -> PathBuf {
    let mut output = trace_path.to_path_buf();
    output.set_extension("html");
    output
}

fn escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}
