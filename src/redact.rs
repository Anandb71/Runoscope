use anyhow::{Context, Result};
use regex::Regex;

use crate::trace::{Risk, RiskLevel};

#[derive(Debug, Clone)]
pub struct ScanResult {
    pub redacted: String,
    pub risks: Vec<Risk>,
}

pub fn scan_and_redact(input: &str, redact: bool) -> Result<ScanResult> {
    let patterns = secret_patterns()?;
    let mut redacted = input.to_string();
    let mut risks = Vec::new();

    for pattern in patterns {
        for capture in pattern.regex.captures_iter(input) {
            let matched = capture.get(0).map(|m| m.as_str()).unwrap_or_default();
            risks.push(Risk::new(
                pattern.level,
                pattern.code,
                pattern.message,
                Some(mask(matched)),
            ));
        }
        if redact {
            redacted = pattern
                .regex
                .replace_all(&redacted, format!("[REDACTED:{}]", pattern.code))
                .to_string();
        }
    }

    Ok(ScanResult { redacted, risks })
}

pub fn scan_command(
    command: &[String],
    redact: bool,
    enabled: bool,
) -> Result<(Vec<String>, Vec<Risk>)> {
    if !enabled {
        return Ok((command.to_vec(), Vec::new()));
    }
    let mut redacted = Vec::with_capacity(command.len());
    let mut risks = Vec::new();
    for part in command {
        let scan = scan_and_redact(part, redact)?;
        redacted.push(scan.redacted);
        risks.extend(scan.risks);
    }
    Ok((redacted, risks))
}

struct SecretPattern {
    regex: Regex,
    code: &'static str,
    message: &'static str,
    level: RiskLevel,
}

fn secret_patterns() -> Result<Vec<SecretPattern>> {
    Ok(vec![
        SecretPattern {
            regex: Regex::new(r"AKIA[0-9A-Z]{16}").context("invalid AWS key regex")?,
            code: "secret.aws_access_key",
            message: "possible AWS access key detected",
            level: RiskLevel::High,
        },
        SecretPattern {
            regex: Regex::new(r"ghp_[A-Za-z0-9_]{20,}").context("invalid GitHub token regex")?,
            code: "secret.github_token",
            message: "possible GitHub token detected",
            level: RiskLevel::High,
        },
        SecretPattern {
            regex: Regex::new(r"github_pat_[A-Za-z0-9_]{30,}")
                .context("invalid GitHub PAT regex")?,
            code: "secret.github_pat",
            message: "possible GitHub fine-grained token detected",
            level: RiskLevel::High,
        },
        SecretPattern {
            regex: Regex::new(r"sk-[A-Za-z0-9]{20,}").context("invalid OpenAI-style key regex")?,
            code: "secret.openai_style_key",
            message: "possible OpenAI-style API key detected",
            level: RiskLevel::High,
        },
        SecretPattern {
            regex: Regex::new(r"sk-ant-[A-Za-z0-9_-]{60,}").context("invalid Anthropic API key regex")?,
            code: "secret.anthropic_key",
            message: "possible Anthropic API key detected",
            level: RiskLevel::High,
        },
        SecretPattern {
            regex: Regex::new(r"AIzaSy[A-Za-z0-9_-]{33}").context("invalid Gemini API key regex")?,
            code: "secret.gemini_key",
            message: "possible Gemini/Google API key detected",
            level: RiskLevel::High,
        },
        SecretPattern {
            regex: Regex::new(r"hf_[A-Za-z0-9]{34,}").context("invalid Hugging Face token regex")?,
            code: "secret.huggingface_token",
            message: "possible Hugging Face token detected",
            level: RiskLevel::High,
        },
        SecretPattern {
            regex: Regex::new(r"xox[bpar]-[A-Za-z0-9-]{10,}").context("invalid Slack token regex")?,
            code: "secret.slack_token",
            message: "possible Slack token detected",
            level: RiskLevel::High,
        },
        SecretPattern {
            regex: Regex::new(
                r#"(?i)(api[_-]?key|secret|token|password)\s*[:=]\s*['"]?[A-Za-z0-9_\-./+=]{16,}"#,
            )
            .context("invalid generic secret regex")?,
            code: "secret.generic_assignment",
            message: "possible hardcoded secret assignment detected",
            level: RiskLevel::Medium,
        },
    ])
}

fn mask(value: &str) -> String {
    let chars = value.chars().collect::<Vec<_>>();
    if chars.len() <= 8 {
        return "*".repeat(chars.len());
    }
    let start = chars.iter().take(4).collect::<String>();
    let end = chars
        .iter()
        .rev()
        .take(4)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect::<String>();
    format!("{start}...{end}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_openai_style_key() {
        let input = "token sk-1234567890123456789012345";
        let scan = scan_and_redact(input, true).expect("scan succeeds");
        assert!(scan.redacted.contains("[REDACTED:secret.openai_style_key]"));
        assert!(!scan.redacted.contains("sk-1234567890123456789012345"));
        assert_eq!(scan.risks.len(), 1);
    }

    #[test]
    fn redacts_anthropic_key() {
        let input = "key sk-ant-api03-abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef123456789012345";
        let scan = scan_and_redact(input, true).expect("scan succeeds");
        assert!(scan.redacted.contains("[REDACTED:secret.anthropic_key]"));
        assert_eq!(scan.risks.len(), 1);
    }

    #[test]
    fn redacts_gemini_key() {
        let input = "key AIzaSyAbCdEfGhIjKlMnOpQrStUvWxYz1234567";
        let scan = scan_and_redact(input, true).expect("scan succeeds");
        assert!(scan.redacted.contains("[REDACTED:secret.gemini_key]"));
        assert_eq!(scan.risks.len(), 1);
    }

    #[test]
    fn redacts_huggingface_token() {
        let input = "hf_abcdefghijklmnopqrstuvwxyz0123456789";
        let scan = scan_and_redact(input, true).expect("scan succeeds");
        assert!(scan.redacted.contains("[REDACTED:secret.huggingface_token]"));
        assert_eq!(scan.risks.len(), 1);
    }

    #[test]
    fn redacts_slack_token() {
        let input = "xoxb-1234567890-abcdef";
        let scan = scan_and_redact(input, true).expect("scan succeeds");
        assert!(scan.redacted.contains("[REDACTED:secret.slack_token]"));
        assert_eq!(scan.risks.len(), 1);
    }

    #[test]
    fn command_scan_redacts_metadata() {
        let command = vec![
            "agent".to_string(),
            "sk-1234567890123456789012345".to_string(),
        ];
        let (redacted, risks) = scan_command(&command, true, true).expect("scan succeeds");
        assert_eq!(redacted[1], "[REDACTED:secret.openai_style_key]");
        assert_eq!(risks.len(), 1);
    }
}
