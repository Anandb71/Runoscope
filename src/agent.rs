use std::{
    path::Path,
    process::{Command, Stdio},
};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AgentInfo {
    pub kind: AgentKind,
    pub display_name: String,
    pub executable: String,
    pub confidence: f32,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AgentProbe {
    pub kind: AgentKind,
    pub display_name: String,
    pub command: String,
    pub available: bool,
    pub path: Option<String>,
    pub version: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum AgentKind {
    Codex,
    ClaudeCode,
    OpenCode,
    Aider,
    Goose,
    GeminiCli,
    Cline,
    Cursor,
    McpServer,
    GenericCommand,
    Unknown,
}

impl Default for AgentInfo {
    fn default() -> Self {
        Self {
            kind: AgentKind::Unknown,
            display_name: "Unknown".to_string(),
            executable: String::new(),
            confidence: 0.0,
            notes: Vec::new(),
        }
    }
}

pub fn detect(command: &[String]) -> AgentInfo {
    let executable = command.first().cloned().unwrap_or_default();
    let lowered = executable_name(&executable).to_ascii_lowercase();
    let full = command.join(" ").to_ascii_lowercase();

    let (kind, display_name, confidence) = if lowered.contains("codex") {
        (AgentKind::Codex, "Codex", 0.98)
    } else if lowered.contains("claude") {
        (AgentKind::ClaudeCode, "Claude Code", 0.98)
    } else if lowered.contains("opencode") || lowered == "oc" {
        (AgentKind::OpenCode, "OpenCode", 0.96)
    } else if lowered.contains("aider") {
        (AgentKind::Aider, "Aider", 0.96)
    } else if lowered.contains("goose") {
        (AgentKind::Goose, "Goose", 0.94)
    } else if lowered.contains("gemini") {
        (AgentKind::GeminiCli, "Gemini CLI", 0.94)
    } else if lowered.contains("cline") {
        (AgentKind::Cline, "Cline", 0.90)
    } else if lowered.contains("cursor") {
        (AgentKind::Cursor, "Cursor", 0.90)
    } else if full.contains("mcp") {
        (AgentKind::McpServer, "MCP Server", 0.72)
    } else if !executable.is_empty() {
        (AgentKind::GenericCommand, "Generic command", 0.50)
    } else {
        (AgentKind::Unknown, "Unknown", 0.0)
    };

    let notes = if kind == AgentKind::GenericCommand {
        vec!["No first-class agent adapter matched; captured as a generic process.".to_string()]
    } else {
        Vec::new()
    };

    AgentInfo {
        kind,
        display_name: display_name.to_string(),
        executable,
        confidence,
        notes,
    }
}

pub fn inventory(include_versions: bool) -> Vec<AgentProbe> {
    known_agents()
        .into_iter()
        .map(|known| {
            let path = find_on_path(known.command);
            let version = if include_versions && path.is_some() {
                version_string(known.command)
            } else {
                None
            };
            AgentProbe {
                kind: known.kind,
                display_name: known.display_name.to_string(),
                command: known.command.to_string(),
                available: path.is_some(),
                path,
                version,
            }
        })
        .collect()
}

struct KnownAgent {
    kind: AgentKind,
    display_name: &'static str,
    command: &'static str,
}

fn known_agents() -> Vec<KnownAgent> {
    vec![
        KnownAgent {
            kind: AgentKind::Codex,
            display_name: "Codex",
            command: "codex",
        },
        KnownAgent {
            kind: AgentKind::ClaudeCode,
            display_name: "Claude Code",
            command: "claude",
        },
        KnownAgent {
            kind: AgentKind::OpenCode,
            display_name: "OpenCode",
            command: "opencode",
        },
        KnownAgent {
            kind: AgentKind::Aider,
            display_name: "Aider",
            command: "aider",
        },
        KnownAgent {
            kind: AgentKind::Goose,
            display_name: "Goose",
            command: "goose",
        },
        KnownAgent {
            kind: AgentKind::GeminiCli,
            display_name: "Gemini CLI",
            command: "gemini",
        },
        KnownAgent {
            kind: AgentKind::Cline,
            display_name: "Cline",
            command: "cline",
        },
        KnownAgent {
            kind: AgentKind::Cursor,
            display_name: "Cursor",
            command: "cursor",
        },
    ]
}

fn find_on_path(command: &str) -> Option<String> {
    let output = if cfg!(windows) {
        Command::new("where.exe").arg(command).output().ok()?
    } else {
        Command::new("sh")
            .args(["-c", &format!("command -v {}", shell_quote(command))])
            .output()
            .ok()?
    };
    if !output.status.success() {
        return None;
    }
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .map(str::to_string)
}

fn version_string(command: &str) -> Option<String> {
    let output = Command::new(command)
        .arg("--version")
        .stdin(Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = if output.stdout.is_empty() {
        String::from_utf8_lossy(&output.stderr).to_string()
    } else {
        String::from_utf8_lossy(&output.stdout).to_string()
    };
    text.lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .map(str::to_string)
}

fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn executable_name(executable: &str) -> String {
    Path::new(executable)
        .file_stem()
        .and_then(|name| name.to_str())
        .unwrap_or(executable)
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_codex() {
        let agent = detect(&["codex".to_string()]);
        assert_eq!(agent.kind, AgentKind::Codex);
    }

    #[test]
    fn detects_generic_command() {
        let agent = detect(&["powershell".to_string(), "-Command".to_string()]);
        assert_eq!(agent.kind, AgentKind::GenericCommand);
    }

    #[test]
    fn inventory_contains_codex_probe() {
        let probes = inventory(false);
        assert!(probes.iter().any(|probe| probe.command == "codex"));
    }
}
