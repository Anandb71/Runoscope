use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::{Args, Parser, Subcommand, ValueEnum};

use crate::{
    agent, diff, inspect, mcp_proxy,
    policy::{GuardMode, Policy},
    receipt,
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
    /// Fail unless a trace satisfies CI/release gates.
    Gate(GateArgs),
    /// Create, verify, or sign detached trace receipts.
    #[command(subcommand)]
    Receipt(ReceiptCommand),
    /// List known AI-agent CLIs visible on PATH.
    Agents(AgentsArgs),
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

    /// Spawn the command in a pseudo-terminal for interactive terminal-native agents.
    #[arg(long)]
    pub pty: bool,

    /// Kill the wrapped command if it runs longer than this many seconds. PTY mode defaults to 300.
    #[arg(long)]
    pub timeout_seconds: Option<u64>,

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
pub struct GateArgs {
    /// Trace file to gate.
    pub trace: PathBuf,

    /// Maximum total risks. Omit to allow any total risk count if severity budgets pass.
    #[arg(long)]
    pub max_risks: Option<usize>,

    /// Maximum high-or-worse risks.
    #[arg(long, default_value_t = 0)]
    pub max_high: usize,

    /// Maximum critical risks.
    #[arg(long, default_value_t = 0)]
    pub max_critical: usize,

    /// Allow non-zero process exit codes.
    #[arg(long)]
    pub allow_nonzero_exit: bool,

    /// Allow process timeout findings.
    #[arg(long)]
    pub allow_timeout: bool,
}

#[derive(Debug, Subcommand)]
pub enum ReceiptCommand {
    /// Create a detached receipt for a trace.
    Create(ReceiptCreateArgs),
    /// Verify a detached receipt against a trace.
    Verify(ReceiptVerifyArgs),
    /// Generate an Ed25519 signing keypair.
    Keygen(ReceiptKeygenArgs),
}

#[derive(Debug, Args)]
pub struct ReceiptCreateArgs {
    /// Trace file to receipt.
    pub trace: PathBuf,

    /// Output receipt path. Defaults to replacing the trace extension with .receipt.json.
    #[arg(short, long)]
    pub output: Option<PathBuf>,

    /// Optional Ed25519 private key file as 32-byte hex.
    #[arg(long)]
    pub private_key: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct ReceiptVerifyArgs {
    /// Trace file to compare with the receipt.
    pub trace: PathBuf,

    /// Receipt JSON file.
    pub receipt: PathBuf,

    /// Optional Ed25519 public key file as 32-byte hex. If omitted, use the key embedded in the receipt.
    #[arg(long)]
    pub public_key: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct ReceiptKeygenArgs {
    /// Private key output path.
    #[arg(long, default_value = ".runoscope/keys/runoscope.ed25519")]
    pub private_key: PathBuf,

    /// Public key output path.
    #[arg(long, default_value = ".runoscope/keys/runoscope.ed25519.pub")]
    pub public_key: PathBuf,

    /// Overwrite existing key files.
    #[arg(long)]
    pub force: bool,
}

#[derive(Debug, Args)]
pub struct AgentsArgs {
    /// Emit JSON instead of a table.
    #[arg(long)]
    pub json: bool,

    /// Also run each available agent with --version.
    #[arg(long)]
    pub versions: bool,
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
        Command::Gate(args) => inspect::gate(
            &args.trace,
            inspect::GateOptions {
                max_risks: args.max_risks,
                max_high: args.max_high,
                max_critical: args.max_critical,
                require_exit_zero: !args.allow_nonzero_exit,
                allow_timeout: args.allow_timeout,
            },
        ),
        Command::Receipt(args) => match args {
            ReceiptCommand::Create(args) => receipt::create(receipt::CreateOptions {
                trace: args.trace,
                output: args.output,
                private_key: args.private_key,
            })
            .map(|_| ()),
            ReceiptCommand::Verify(args) => receipt::verify(receipt::VerifyOptions {
                trace: args.trace,
                receipt: args.receipt,
                public_key: args.public_key,
            }),
            ReceiptCommand::Keygen(args) => receipt::keygen(receipt::KeygenOptions {
                private_key: args.private_key,
                public_key: args.public_key,
                force: args.force,
            }),
        },
        Command::Agents(args) => {
            let probes = agent::inventory(args.versions);
            if args.json {
                println!("{}", serde_json::to_string_pretty(&probes)?);
            } else {
                println!("{:<16} {:<10} Path", "Agent", "Available");
                for probe in probes {
                    println!(
                        "{:<16} {:<10} {}",
                        probe.display_name,
                        if probe.available { "yes" } else { "no" },
                        probe.path.unwrap_or_else(|| "-".to_string())
                    );
                    if let Some(version) = probe.version {
                        println!("{:<16} {:<10} {}", "", "version", version);
                    }
                }
            }
            Ok(())
        }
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
