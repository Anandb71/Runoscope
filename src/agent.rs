use std::path::Path;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AgentInfo {
    pub kind: AgentKind,
    pub display_name: String,
    pub executable: String,
    pub confidence: f32,
    pub notes: Vec<String>,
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
}
