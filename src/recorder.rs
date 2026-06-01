use std::{
    io::{BufRead, BufReader, Write},
    path::PathBuf,
    process::{Command, Stdio},
    sync::{Arc, Mutex},
    thread,
};

use anyhow::{Context, Result};
use chrono::Utc;
use serde_json::json;
use uuid::Uuid;

use crate::{
    agent,
    cli::RunArgs,
    git,
    policy::{GuardMode, Policy},
    redact,
    trace::{Risk, RiskLevel, TraceHeader, TraceMode, TraceWriter, default_trace_path},
};

pub struct RecordOptions {
    pub output: PathBuf,
    pub repo: PathBuf,
    pub policy: Policy,
    pub command: Vec<String>,
    pub guard: bool,
    pub allow_dangerous: bool,
    pub redact: bool,
}

#[derive(Debug)]
pub struct RecordResult {
    pub trace_path: PathBuf,
    pub exit_code: Option<i32>,
    pub risks: Vec<Risk>,
    pub high_risk_count: usize,
    pub guard_failed: bool,
}

impl RecordOptions {
    pub fn from_run_args(args: RunArgs, policy: Policy, guard: bool) -> Result<Self> {
        let run_id = Uuid::new_v4();
        let output = args
            .output
            .unwrap_or_else(|| default_trace_path(if guard { "guard" } else { "record" }, run_id));
        if args.command.is_empty() {
            anyhow::bail!("missing command");
        }
        Ok(Self {
            output,
            repo: args.repo,
            policy,
            command: args.command,
            guard,
            allow_dangerous: false,
            redact: !args.no_redact,
        })
    }
}

pub fn record(options: RecordOptions) -> Result<RecordResult> {
    let cwd = std::env::current_dir().context("failed to read current directory")?;
    let repo_root = git::repo_root(&options.repo).map(|path| path.display().to_string());
    let run_id = Uuid::new_v4();
    let (trace_command, command_secret_risks) =
        redact::scan_command(&options.command, options.redact, options.policy.secret_scan)?;
    let header = TraceHeader {
        schema_version: crate::trace::SCHEMA_VERSION.to_string(),
        run_id,
        runoscope_version: env!("CARGO_PKG_VERSION").to_string(),
        mode: if options.guard {
            TraceMode::Guard
        } else {
            TraceMode::Record
        },
        started_at: Utc::now(),
        cwd: cwd.display().to_string(),
        repo_root,
        command: trace_command.clone(),
        agent: agent::detect(&trace_command),
        policy: options.policy.snapshot(),
        host_os: std::env::consts::OS.to_string(),
    };

    let mut writer = TraceWriter::create(&options.output, header)?;
    let mut all_risks = Vec::new();

    let decision = options.policy.evaluate_command(&options.command)?;
    let mut preflight_risks = decision.risks.clone();
    preflight_risks.extend(command_secret_risks.clone());
    all_risks.extend(preflight_risks.clone());
    writer.event(
        "policy.preflight",
        json!({
            "allow": decision.allow,
            "command": &trace_command,
            "mode": options.policy.mode,
        }),
        preflight_risks,
    )?;

    if !decision.allow && !options.allow_dangerous {
        writer.event(
            "process.blocked",
            json!({ "reason": "policy preflight denied command" }),
            Vec::new(),
        )?;
        return summarize(
            options.output,
            None,
            all_risks,
            &options.policy,
            options.guard,
        );
    }

    let before = git::snapshot(&options.repo);
    writer.event(
        "git.status.before",
        serde_json::to_value(&before)?,
        Vec::new(),
    )?;

    writer.event(
        "process.start",
        json!({
            "program": &trace_command[0],
            "args": &trace_command[1..],
            "started_at": Utc::now(),
        }),
        Vec::new(),
    )?;

    let mut child = Command::new(&options.command[0])
        .args(&options.command[1..])
        .stdin(Stdio::inherit())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("failed to spawn {}", options.command[0]))?;

    let shared = Arc::new(Mutex::new(writer));
    let stdout = child.stdout.take().context("failed to capture stdout")?;
    let stderr = child.stderr.take().context("failed to capture stderr")?;
    let stdout_writer = Arc::clone(&shared);
    let stderr_writer = Arc::clone(&shared);
    let redact_stdout = options.redact;
    let redact_stderr = options.redact;
    let secret_scan_stdout = options.policy.secret_scan;
    let secret_scan_stderr = options.policy.secret_scan;

    let stdout_handle = thread::spawn(move || {
        stream_output(
            stdout,
            std::io::stdout(),
            "process.stdout",
            stdout_writer,
            redact_stdout,
            secret_scan_stdout,
        )
    });
    let stderr_handle = thread::spawn(move || {
        stream_output(
            stderr,
            std::io::stderr(),
            "process.stderr",
            stderr_writer,
            redact_stderr,
            secret_scan_stderr,
        )
    });

    let status = child.wait().context("failed to wait for child process")?;
    let stdout_risks = stdout_handle
        .join()
        .map_err(|_| anyhow::anyhow!("stdout thread panicked"))??;
    let stderr_risks = stderr_handle
        .join()
        .map_err(|_| anyhow::anyhow!("stderr thread panicked"))??;
    all_risks.extend(stdout_risks);
    all_risks.extend(stderr_risks);

    let mut writer = Arc::try_unwrap(shared)
        .map_err(|_| anyhow::anyhow!("trace writer still shared"))?
        .into_inner()
        .map_err(|_| anyhow::anyhow!("trace writer lock poisoned"))?;

    writer.event(
        "process.exit",
        json!({
            "success": status.success(),
            "code": status.code(),
        }),
        Vec::new(),
    )?;

    let after = git::snapshot(&options.repo);
    writer.event(
        "git.status.after",
        serde_json::to_value(&after)?,
        Vec::new(),
    )?;

    let diff = git::diff(&options.repo);
    let diff_scan = if options.policy.secret_scan {
        redact::scan_and_redact(&diff, options.redact)?
    } else {
        redact::ScanResult {
            redacted: diff,
            risks: Vec::new(),
        }
    };
    all_risks.extend(diff_scan.risks.clone());
    writer.event(
        "git.diff",
        json!({
            "diff": diff_scan.redacted,
            "changed_files": git::changed_files_from_status(&after.status_short),
        }),
        diff_scan.risks,
    )?;

    drop(writer);
    summarize(
        options.output,
        status.code(),
        all_risks,
        &options.policy,
        options.guard,
    )
}

pub fn doctor() -> Result<()> {
    Command::new("git")
        .arg("--version")
        .output()
        .context("git is required for repository snapshots")?;
    Ok(())
}

fn stream_output<R, W>(
    reader: R,
    mut passthrough: W,
    kind: &'static str,
    writer: Arc<Mutex<TraceWriter>>,
    redact: bool,
    secret_scan: bool,
) -> Result<Vec<Risk>>
where
    R: std::io::Read,
    W: Write,
{
    let mut risks = Vec::new();
    let reader = BufReader::new(reader);
    for line in reader.lines() {
        let line = line.context("failed to read process output")?;
        let scan = if secret_scan {
            redact::scan_and_redact(&line, redact)?
        } else {
            redact::ScanResult {
                redacted: line,
                risks: Vec::new(),
            }
        };
        writeln!(passthrough, "{}", scan.redacted)?;
        risks.extend(scan.risks.clone());
        writer
            .lock()
            .map_err(|_| anyhow::anyhow!("trace writer lock poisoned"))?
            .event(kind, json!({ "line": scan.redacted }), scan.risks)?;
    }
    Ok(risks)
}

fn summarize(
    trace_path: PathBuf,
    exit_code: Option<i32>,
    risks: Vec<Risk>,
    policy: &Policy,
    guard: bool,
) -> Result<RecordResult> {
    let high_risk_count = risks
        .iter()
        .filter(|risk| risk.level >= RiskLevel::High)
        .count();
    let guard_failed = guard
        && policy.mode != GuardMode::Observe
        && risks.iter().any(|risk| risk.level >= policy.fail_on);
    Ok(RecordResult {
        trace_path,
        exit_code,
        risks,
        high_risk_count,
        guard_failed,
    })
}
