mod agent;
mod cli;
mod diff;
mod git;
mod inspect;
mod mcp_proxy;
mod policy;
mod receipt;
mod recorder;
mod redact;
mod replay;
mod report;
mod trace;

use anyhow::Result;
use clap::Parser;

fn main() -> Result<()> {
    let args = cli::Cli::parse();
    cli::run(args)
}
