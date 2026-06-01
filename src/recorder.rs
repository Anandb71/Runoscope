use std::{
    io::{BufRead, BufReader, Read, Write},
    path::PathBuf,
    process::{Child as ProcessChild, Command, ExitStatus as ProcessExitStatus, Stdio},
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use chrono::Utc;
use portable_pty::{CommandBuilder, PtySize, native_pty_system};
use serde_json::json;
use uuid::Uuid;

use crate::{
    agent,
    cli::RunArgs,
    git,
    policy::{GuardMode, Policy},
    redact,
    trace::{
        CaptureInfo, CaptureMode, Risk, RiskLevel, TraceHeader, TraceMode, TraceWriter,
        default_trace_path,
    },
};

pub struct RecordOptions {
    pub output: PathBuf,
    pub repo: PathBuf,
    pub policy: Policy,
    pub command: Vec<String>,
    pub guard: bool,
    pub allow_dangerous: bool,
    pub redact: bool,
    pub pty: bool,
    pub timeout_seconds: Option<u64>,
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
            pty: args.pty,
            timeout_seconds: if args.pty && args.timeout_seconds.is_none() {
                Some(300)
            } else {
                args.timeout_seconds
            },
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
        capture: if options.pty {
            CaptureInfo {
                mode: CaptureMode::Pty,
                stdin: "closed".to_string(),
                stdout: "pty".to_string(),
                stderr: "pty".to_string(),
                terminal: Some("portable-pty".to_string()),
            }
        } else {
            CaptureInfo::default()
        },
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
            "capture": if options.pty { "pty" } else { "pipes" },
            "timeout_seconds": options.timeout_seconds,
        }),
        Vec::new(),
    )?;

    let (status_code, mut output_risks) = if options.pty {
        run_with_pty(&options, writer)?
    } else {
        run_with_pipes(&options, writer)?
    };
    all_risks.append(&mut output_risks);

    summarize(
        options.output,
        status_code,
        all_risks,
        &options.policy,
        options.guard,
    )
}

fn run_with_pipes(
    options: &RecordOptions,
    writer: TraceWriter,
) -> Result<(Option<i32>, Vec<Risk>)> {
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

    let (status, mut wait_risks) = wait_for_process(&mut child, options.timeout_seconds)?;
    let stdout_risks = stdout_handle
        .join()
        .map_err(|_| anyhow::anyhow!("stdout thread panicked"))??;
    let stderr_risks = stderr_handle
        .join()
        .map_err(|_| anyhow::anyhow!("stderr thread panicked"))??;
    let mut output_risks = Vec::new();
    output_risks.extend(stdout_risks);
    output_risks.extend(stderr_risks);
    output_risks.append(&mut wait_risks);

    let mut writer = Arc::try_unwrap(shared)
        .map_err(|_| anyhow::anyhow!("trace writer still shared"))?
        .into_inner()
        .map_err(|_| anyhow::anyhow!("trace writer lock poisoned"))?;

    writer.event(
        "process.exit",
        json!({
            "success": status.success(),
            "code": status.code,
            "timed_out": status.timed_out,
        }),
        status.risks.clone(),
    )?;

    let code = status.code;
    output_risks.extend(finish_git_capture(options, writer)?);
    Ok((code, output_risks))
}

fn run_with_pty(options: &RecordOptions, writer: TraceWriter) -> Result<(Option<i32>, Vec<Risk>)> {
    let pty_system = native_pty_system();
    let pair = pty_system
        .openpty(PtySize {
            rows: 30,
            cols: 120,
            pixel_width: 0,
            pixel_height: 0,
        })
        .context("failed to open pseudo-terminal")?;
    let mut command = CommandBuilder::new(&options.command[0]);
    command.args(&options.command[1..]);
    let mut child = pair
        .slave
        .spawn_command(command)
        .with_context(|| format!("failed to spawn {} in pseudo-terminal", options.command[0]))?;
    drop(pair.slave);

    let mut reader = pair
        .master
        .try_clone_reader()
        .context("failed to open PTY reader")?;
    let shared = Arc::new(Mutex::new(writer));
    let reader_writer = Arc::clone(&shared);
    let redact_output = options.redact;
    let secret_scan_output = options.policy.secret_scan;
    let output_handle = thread::spawn(move || {
        stream_pty_output(
            &mut reader,
            reader_writer,
            redact_output,
            secret_scan_output,
        )
    });

    let (status, mut wait_risks) = wait_for_pty_child(&mut child, options.timeout_seconds)?;
    drop(pair.master);
    let mut output_risks = output_handle
        .join()
        .map_err(|_| anyhow::anyhow!("PTY output thread panicked"))??;
    output_risks.append(&mut wait_risks);
    let mut writer = Arc::try_unwrap(shared)
        .map_err(|_| anyhow::anyhow!("trace writer still shared"))?
        .into_inner()
        .map_err(|_| anyhow::anyhow!("trace writer lock poisoned"))?;
    writer.event(
        "process.exit",
        json!({
            "success": status.success(),
            "code": status.code,
            "timed_out": status.timed_out,
        }),
        status.risks.clone(),
    )?;

    output_risks.extend(finish_git_capture(options, writer)?);
    Ok((status.code, output_risks))
}

#[derive(Debug)]
struct WaitStatus {
    code: Option<i32>,
    timed_out: bool,
    risks: Vec<Risk>,
}

impl WaitStatus {
    fn success(&self) -> bool {
        self.code == Some(0) && !self.timed_out
    }
}

fn wait_for_process(
    child: &mut ProcessChild,
    timeout_seconds: Option<u64>,
) -> Result<(WaitStatus, Vec<Risk>)> {
    match timeout_seconds {
        Some(seconds) => {
            let deadline = Instant::now() + Duration::from_secs(seconds);
            loop {
                if let Some(status) = child.try_wait().context("failed to poll child process")? {
                    let wait_status = wait_status_from_process(status, false);
                    return Ok((wait_status, Vec::new()));
                }
                if Instant::now() >= deadline {
                    child
                        .kill()
                        .context("failed to kill timed-out child process")?;
                    let status = child
                        .wait()
                        .context("failed to wait for killed child process")?;
                    let risk = Risk::new(
                        RiskLevel::High,
                        "process.timeout",
                        format!("process exceeded timeout of {seconds} second(s)"),
                        None,
                    );
                    let mut wait_status = wait_status_from_process(status, true);
                    wait_status.risks.push(risk.clone());
                    return Ok((wait_status, vec![risk]));
                }
                thread::sleep(Duration::from_millis(50));
            }
        }
        None => {
            let status = child.wait().context("failed to wait for child process")?;
            let wait_status = wait_status_from_process(status, false);
            Ok((wait_status, Vec::new()))
        }
    }
}

fn wait_for_pty_child(
    child: &mut Box<dyn portable_pty::Child + Send + Sync>,
    timeout_seconds: Option<u64>,
) -> Result<(WaitStatus, Vec<Risk>)> {
    match timeout_seconds {
        Some(seconds) => {
            let deadline = Instant::now() + Duration::from_secs(seconds);
            loop {
                if let Some(status) = child.try_wait().context("failed to poll PTY child")? {
                    let wait_status = wait_status_from_pty(status, false);
                    return Ok((wait_status, Vec::new()));
                }
                if Instant::now() >= deadline {
                    child.kill().context("failed to kill timed-out PTY child")?;
                    let status = child
                        .wait()
                        .context("failed to wait for killed PTY child")?;
                    let risk = Risk::new(
                        RiskLevel::High,
                        "process.timeout",
                        format!("PTY process exceeded timeout of {seconds} second(s)"),
                        None,
                    );
                    let mut wait_status = wait_status_from_pty(status, true);
                    wait_status.risks.push(risk.clone());
                    return Ok((wait_status, vec![risk]));
                }
                thread::sleep(Duration::from_millis(50));
            }
        }
        None => {
            let status = child.wait().context("failed to wait for PTY child")?;
            let wait_status = wait_status_from_pty(status, false);
            Ok((wait_status, Vec::new()))
        }
    }
}

fn wait_status_from_process(status: ProcessExitStatus, timed_out: bool) -> WaitStatus {
    WaitStatus {
        code: status.code(),
        timed_out,
        risks: Vec::new(),
    }
}

fn wait_status_from_pty(status: portable_pty::ExitStatus, timed_out: bool) -> WaitStatus {
    WaitStatus {
        code: Some(status.exit_code() as i32),
        timed_out,
        risks: Vec::new(),
    }
}

fn stream_pty_output<R>(
    reader: &mut R,
    writer: Arc<Mutex<TraceWriter>>,
    redact: bool,
    secret_scan: bool,
) -> Result<Vec<Risk>>
where
    R: Read,
{
    let mut stdout = std::io::stdout();
    let mut output_risks = Vec::new();
    let mut buffer = [0_u8; 8192];
    loop {
        let read = reader
            .read(&mut buffer)
            .context("failed to read PTY output")?;
        if read == 0 {
            break;
        }
        let text = String::from_utf8_lossy(&buffer[..read]).to_string();
        let scan = if secret_scan {
            redact::scan_and_redact(&text, redact)?
        } else {
            redact::ScanResult {
                redacted: text,
                risks: Vec::new(),
            }
        };
        write!(stdout, "{}", scan.redacted)?;
        stdout.flush()?;
        output_risks.extend(scan.risks.clone());
        writer
            .lock()
            .map_err(|_| anyhow::anyhow!("trace writer lock poisoned"))?
            .event(
                "terminal.output",
                json!({ "text": scan.redacted }),
                scan.risks,
            )?;
    }
    Ok(output_risks)
}

fn finish_git_capture(options: &RecordOptions, mut writer: TraceWriter) -> Result<Vec<Risk>> {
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
    let risks = diff_scan.risks.clone();
    writer.event(
        "git.diff",
        json!({
            "diff": diff_scan.redacted,
            "changed_files": git::changed_files_from_status(&after.status_short),
        }),
        diff_scan.risks,
    )?;

    Ok(risks)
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
