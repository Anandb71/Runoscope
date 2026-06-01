use std::{
    path::{Path, PathBuf},
    process::Command,
};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitSnapshot {
    pub repo_root: Option<String>,
    pub status_short: String,
}

pub fn repo_root(path: &Path) -> Option<PathBuf> {
    let output = Command::new("git")
        .arg("-C")
        .arg(path)
        .args(["rev-parse", "--show-toplevel"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if text.is_empty() {
        None
    } else {
        Some(PathBuf::from(text))
    }
}

pub fn snapshot(path: &Path) -> GitSnapshot {
    let root = repo_root(path);
    let status_short = run_git(path, &["status", "--short"]).unwrap_or_default();
    GitSnapshot {
        repo_root: root.map(|path| path.display().to_string()),
        status_short,
    }
}

pub fn diff(path: &Path) -> String {
    let unstaged = run_git(path, &["diff", "--no-ext-diff", "--no-color"]).unwrap_or_default();
    let staged =
        run_git(path, &["diff", "--cached", "--no-ext-diff", "--no-color"]).unwrap_or_default();
    match (unstaged.trim().is_empty(), staged.trim().is_empty()) {
        (true, true) => String::new(),
        (false, true) => unstaged,
        (true, false) => staged,
        (false, false) => format!("{unstaged}\n\n# staged\n{staged}"),
    }
}

pub fn changed_files_from_status(status: &str) -> Vec<String> {
    status
        .lines()
        .filter_map(|line| {
            if line.len() < 4 {
                return None;
            }
            Some(line[3..].trim().to_string())
        })
        .filter(|line| !line.is_empty())
        .collect()
}

fn run_git(path: &Path, args: &[&str]) -> Option<String> {
    let output = Command::new("git")
        .arg("-C")
        .arg(path)
        .args(args)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&output.stdout).to_string())
}
