use std::{io::Write, path::Path};

use anyhow::Result;

use crate::trace;

pub fn replay(path: &Path, metadata: bool) -> Result<()> {
    let events = trace::read_trace(path)?;
    trace::verify_hash_chain(&events)?;
    for event in events {
        match event.kind.as_str() {
            "process.stdout" => {
                if metadata {
                    print!("[{} #{} stdout] ", event.timestamp, event.seq);
                }
                if let Some(line) = event.data.get("line").and_then(|value| value.as_str()) {
                    println!("{line}");
                }
            }
            "process.stderr" => {
                if metadata {
                    eprint!("[{} #{} stderr] ", event.timestamp, event.seq);
                }
                if let Some(line) = event.data.get("line").and_then(|value| value.as_str()) {
                    eprintln!("{line}");
                }
            }
            "process.start" | "process.exit" | "process.blocked" if metadata => {
                println!(
                    "[{} #{} {}] {}",
                    event.timestamp, event.seq, event.kind, event.data
                );
            }
            _ => {}
        }
    }
    std::io::stdout().flush()?;
    std::io::stderr().flush()?;
    Ok(())
}
