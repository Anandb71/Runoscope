use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::{Args, Parser, Subcommand, ValueEnum};

use crate::{
    diff, inspect, mcp_proxy,
    policy::{GuardMode, Policy},
    recorder::{self, RecordOptions},
    replay, report,
};

#[derive(Debug, Parser)]
#[command(
    name = "runoscope",
    version,
    about = "Portable flight recorder and guard for AI coding-agent runs.",
    long_about = "Runoscope wraps AI coding agents and produces a portable .runo JSONL trace: commands, output, git diffs, policy decisions, secret findings, MCP traffic, and a static report."
)]
pub struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Record a command into a .runo trace.
    Record(RunArgs),
    /// Record a command and fail if guard policy detects high-risk behavior.
    Guard(GuardArgs),
    /// Render a portable static HTML report from a trace.
    Report(ReportArgs),
    /// Replay captured output from a trace.
    Replay(ReplayArgs),
    /// Compare two traces.
    Diff(DiffArgs),
    /// Verify the trace hash chain and print a portable receipt.
    Verify(TraceReadArgs),
    /// Print a trace summary for humans or machines.
    Summary(TraceReadArgs),
    /// Wrap an MCP stdio server and audit JSON-RPC traffic.
    McpProxy(McpProxyArgs),
    /// Write a starter policy file.
    InitPolicy(InitPolicyArgs),
    /// Check local prerequisites.
    Doctor,
}

#[derive(Debug, Args, Clone)]
pub struct RunArgs {
    /// Output trace path. Defaults to .runoscope/runs/<run_id>.runo.jsonl.
    #[arg(short, long)]
    pub output: Option<PathBuf>,

    /// Repository or working directory to snapshot with git.
    #[arg(long, default_value = ".")]
    pub repo: PathBuf,

    /// Optional policy JSON file.
    #[arg(long)]
    pub policy: Option<PathBuf>,

    /// Keep raw secrets in the local trace. By default findings are redacted.
    #[arg(long)]
    pub no_redact: bool,

    /// Command to run. Use -- before the command.
    #[arg(last = true, required = true)]
    pub command: Vec<String>,
}

#[derive(Debug, Args, Clone)]
pub struct GuardArgs {
    #[command(flatten)]
    pub run: RunArgs,

    /// Guard mode for this run.
    #[arg(long, value_enum, default_value_t = GuardModeArg::Warn)]
    pub mode: GuardModeArg,

    /// Allow preflight-denied commands but still record and report them.
    #[arg(long)]
    pub allow_dangerous: bool,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum GuardModeArg {
    Observe,
    Warn,
    Strict,
}

impl From<GuardModeArg> for GuardMode {
    fn from(value: GuardModeArg) -> Self {
        match value {
            GuardModeArg::Observe => GuardMode::Observe,
            GuardModeArg::Warn => GuardMode::Warn,
            GuardModeArg::Strict => GuardMode::Strict,
        }
    }
}

#[derive(Debug, Args)]
pub struct ReportArgs {
    /// Trace file to render.
    pub trace: PathBuf,

    /// Output HTML path. Defaults to replacing .jsonl with .html.
    #[arg(short, long)]
    pub output: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct ReplayArgs {
    /// Trace file to replay.
    pub trace: PathBuf,

    /// Show event metadata while replaying.
    #[arg(long)]
    pub metadata: bool,
}

#[derive(Debug, Args)]
pub struct DiffArgs {
    pub left: PathBuf,
    pub right: PathBuf,
}

#[derive(Debug, Args)]
pub struct TraceReadArgs {
    /// Trace file to inspect.
    pub trace: PathBuf,

    /// Emit JSON instead of human-readable text.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct McpProxyArgs {
    /// Output trace path. Defaults to .runoscope/runs/<run_id>.mcp.runo.jsonl.
    #[arg(short, long)]
    pub output: Option<PathBuf>,

    /// Optional policy JSON file.
    #[arg(long)]
    pub policy: Option<PathBuf>,

    /// MCP server command to wrap. Use -- before the command.
    #[arg(last = true, required = true)]
    pub command: Vec<String>,
}

#[derive(Debug, Args)]
pub struct InitPolicyArgs {
    /// Path to write.
    #[arg(short, long, default_value = "runoscope.policy.json")]
    pub output: PathBuf,

    /// Overwrite an existing policy file.
    #[arg(long)]
    pub force: bool,
}

pub fn run(args: Cli) -> Result<()> {
    match args.command {
        Command::Record(args) => {
            let policy = load_policy(args.policy.as_ref())?;
            let result = recorder::record(RecordOptions::from_run_args(args, policy, false)?)?;
            println!("trace: {}", result.trace_path.display());
            if let Some(code) = result.exit_code {
                println!("exit: {code}");
            }
            if !result.risks.is_empty() {
                println!("risks: {}", result.risks.len());
            }
            Ok(())
        }
        Command::Guard(args) => {
            let mut policy = load_policy(args.run.policy.as_ref())?;
            policy.mode = args.mode.into();
            let mut options = RecordOptions::from_run_args(args.run, policy, true)?;
            options.allow_dangerous = args.allow_dangerous;
            let result = recorder::record(options)?;
            println!("trace: {}", result.trace_path.display());
            if let Some(code) = result.exit_code {
                println!("exit: {code}");
            }
            if result.guard_failed {
                anyhow::bail!(
                    "guard failed: {} high-risk finding(s), {} total finding(s)",
                    result.high_risk_count,
                    result.risks.len()
                );
            }
            Ok(())
        }
        Command::Report(args) => {
            let output = report::render_report(&args.trace, args.output.as_ref())?;
            println!("report: {}", output.display());
            Ok(())
        }
        Command::Replay(args) => replay::replay(&args.trace, args.metadata),
        Command::Diff(args) => diff::diff(&args.left, &args.right),
        Command::Verify(args) => inspect::verify(&args.trace, args.json),
        Command::Summary(args) => inspect::print_summary(&args.trace, args.json),
        Command::McpProxy(args) => {
            let policy = load_policy(args.policy.as_ref())?;
            mcp_proxy::run(args.command, args.output, policy)
        }
        Command::InitPolicy(args) => {
            if args.output.exists() && !args.force {
                anyhow::bail!(
                    "{} already exists; pass --force to overwrite",
                    args.output.display()
                );
            }
            let text = serde_json::to_string_pretty(&Policy::default())
                .context("failed to serialize default policy")?;
            std::fs::write(&args.output, text)
                .with_context(|| format!("failed to write policy to {}", args.output.display()))?;
            println!("policy: {}", args.output.display());
            Ok(())
        }
        Command::Doctor => {
            recorder::doctor()?;
            println!("runoscope doctor: ok");
            Ok(())
        }
    }
}

fn load_policy(path: Option<&PathBuf>) -> Result<Policy> {
    match path {
        Some(path) => Policy::from_path(path),
        None => Ok(Policy::default()),
    }
}
