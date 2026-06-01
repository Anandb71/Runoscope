use std::{
    io::{BufRead, BufReader, Write},
    path::PathBuf,
    process::{Command, Stdio},
    sync::{Arc, Mutex},
    thread,
};

use anyhow::{Context, Result};
use chrono::Utc;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    agent,
    policy::Policy,
    redact,
    trace::{Risk, TraceHeader, TraceMode, TraceWriter, default_trace_path},
};

pub fn run(command: Vec<String>, output: Option<PathBuf>, policy: Policy) -> Result<()> {
    if command.is_empty() {
        anyhow::bail!("missing MCP server command");
    }
    let run_id = Uuid::new_v4();
    let output = output.unwrap_or_else(|| default_trace_path("mcp", run_id));
    let cwd = std::env::current_dir().context("failed to read current directory")?;
    let (trace_command, command_secret_risks) =
        redact::scan_command(&command, true, policy.secret_scan)?;
    let header = TraceHeader {
        schema_version: crate::trace::SCHEMA_VERSION.to_string(),
        run_id,
        runoscope_version: env!("CARGO_PKG_VERSION").to_string(),
        mode: TraceMode::McpProxy,
        started_at: Utc::now(),
        cwd: cwd.display().to_string(),
        repo_root: None,
        command: trace_command.clone(),
        agent: agent::detect(&trace_command),
        capture: crate::trace::CaptureInfo {
            mode: crate::trace::CaptureMode::Pipes,
            stdin: "forwarded".to_string(),
            stdout: "forwarded".to_string(),
            stderr: "piped".to_string(),
            terminal: None,
        },
        policy: policy.snapshot(),
        host_os: std::env::consts::OS.to_string(),
    };
    let mut writer = TraceWriter::create(&output, header)?;
    writer.event(
        "mcp.proxy.start",
        json!({ "server": &trace_command[0], "args": &trace_command[1..] }),
        command_secret_risks.clone(),
    )?;

    let decision = policy.evaluate_command(&command)?;
    let mut preflight_risks = decision.risks.clone();
    preflight_risks.extend(command_secret_risks);
    writer.event(
        "policy.preflight",
        json!({ "allow": decision.allow, "command": &trace_command }),
        preflight_risks,
    )?;
    if !decision.allow {
        anyhow::bail!("policy denied MCP server command");
    }

    let mut child = Command::new(&command[0])
        .args(&command[1..])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("failed to spawn MCP server {}", command[0]))?;

    let child_stdin = child
        .stdin
        .take()
        .context("failed to capture child stdin")?;
    let child_stdout = child
        .stdout
        .take()
        .context("failed to capture child stdout")?;
    let child_stderr = child
        .stderr
        .take()
        .context("failed to capture child stderr")?;
    let shared = Arc::new(Mutex::new(writer));

    let stdin_writer = Arc::clone(&shared);
    let stdin_policy = policy.clone();
    let stdin_handle =
        thread::spawn(move || forward_stdin_to_child(child_stdin, stdin_writer, stdin_policy));

    let stdout_writer = Arc::clone(&shared);
    let stdout_policy = policy.clone();
    let stdout_handle =
        thread::spawn(move || forward_child_to_stdout(child_stdout, stdout_writer, stdout_policy));

    let stderr_writer = Arc::clone(&shared);
    let stderr_handle = thread::spawn(move || forward_child_stderr(child_stderr, stderr_writer));

    let status = child.wait().context("failed to wait for MCP server")?;
    let _ = stdin_handle.join();
    stdout_handle
        .join()
        .map_err(|_| anyhow::anyhow!("MCP stdout thread panicked"))??;
    stderr_handle
        .join()
        .map_err(|_| anyhow::anyhow!("MCP stderr thread panicked"))??;

    shared
        .lock()
        .map_err(|_| anyhow::anyhow!("trace writer lock poisoned"))?
        .event(
            "mcp.proxy.exit",
            json!({ "success": status.success(), "code": status.code() }),
            Vec::new(),
        )?;
    Ok(())
}

fn forward_stdin_to_child<W: Write>(
    mut child_stdin: W,
    writer: Arc<Mutex<TraceWriter>>,
    policy: Policy,
) -> Result<()> {
    let stdin = std::io::stdin();
    for line in stdin.lock().lines() {
        let line = line.context("failed to read MCP client line")?;
        let (data, risks, redacted) = classify_mcp_line(&line, "client", &policy)?;
        writer
            .lock()
            .map_err(|_| anyhow::anyhow!("trace writer lock poisoned"))?
            .event("mcp.client", data, risks)?;
        writeln!(child_stdin, "{line}")?;
        child_stdin.flush()?;
        if redacted {
            writer
                .lock()
                .map_err(|_| anyhow::anyhow!("trace writer lock poisoned"))?
                .event(
                    "mcp.redaction",
                    json!({ "direction": "client" }),
                    Vec::new(),
                )?;
        }
    }
    Ok(())
}

fn forward_child_to_stdout<R: std::io::Read>(
    child_stdout: R,
    writer: Arc<Mutex<TraceWriter>>,
    policy: Policy,
) -> Result<()> {
    let reader = BufReader::new(child_stdout);
    let mut stdout = std::io::stdout();
    for line in reader.lines() {
        let line = line.context("failed to read MCP server line")?;
        let (data, risks, _) = classify_mcp_line(&line, "server", &policy)?;
        writer
            .lock()
            .map_err(|_| anyhow::anyhow!("trace writer lock poisoned"))?
            .event("mcp.server", data, risks)?;
        writeln!(stdout, "{line}")?;
        stdout.flush()?;
    }
    Ok(())
}

fn forward_child_stderr<R: std::io::Read>(
    child_stderr: R,
    writer: Arc<Mutex<TraceWriter>>,
) -> Result<()> {
    let reader = BufReader::new(child_stderr);
    let mut stderr = std::io::stderr();
    for line in reader.lines() {
        let line = line.context("failed to read MCP server stderr")?;
        writer
            .lock()
            .map_err(|_| anyhow::anyhow!("trace writer lock poisoned"))?
            .event("mcp.stderr", json!({ "line": line }), Vec::new())?;
        writeln!(stderr, "{line}")?;
        stderr.flush()?;
    }
    Ok(())
}

fn classify_mcp_line(
    line: &str,
    direction: &str,
    policy: &Policy,
) -> Result<(Value, Vec<Risk>, bool)> {
    let scan = if policy.secret_scan {
        redact::scan_and_redact(line, true)?
    } else {
        redact::ScanResult {
            redacted: line.to_string(),
            risks: Vec::new(),
        }
    };
    let parsed = serde_json::from_str::<Value>(line).ok();
    let method = parsed
        .as_ref()
        .and_then(|value| value.get("method"))
        .and_then(Value::as_str)
        .map(str::to_string);
    let tool_name = parsed
        .as_ref()
        .and_then(|value| value.pointer("/params/name"))
        .and_then(Value::as_str)
        .map(str::to_string);
    let id = parsed.as_ref().and_then(|value| value.get("id")).cloned();
    let redacted = scan.redacted != line;
    Ok((
        json!({
            "direction": direction,
            "jsonrpc_id": id,
            "method": method,
            "tool": tool_name,
            "raw": scan.redacted,
        }),
        scan.risks,
        redacted,
    ))
}
