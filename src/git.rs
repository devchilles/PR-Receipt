use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug)]
pub struct GitState {
    pub is_repo: bool,
    pub repo_root: Option<PathBuf>,
    pub head: Option<String>,
    pub dirty: bool,
    pub files: Vec<FileChange>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct FileChange {
    pub path: String,
    pub status: String,
}

impl GitState {
    pub fn detect(cwd: &Path) -> Self {
        let repo_root = git_output(cwd, &["rev-parse", "--show-toplevel"]).ok();
        let Some(repo_root_text) = repo_root else {
            return Self {
                is_repo: false,
                repo_root: None,
                head: None,
                dirty: false,
                files: vec![],
            };
        };

        let repo_root = PathBuf::from(repo_root_text.trim());
        let head = git_output(cwd, &["rev-parse", "HEAD"])
            .ok()
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty());
        let files = git_status(cwd).unwrap_or_default();
        let dirty = !files.is_empty();

        Self {
            is_repo: true,
            repo_root: Some(repo_root),
            head,
            dirty,
            files,
        }
    }
}

pub fn patch(cwd: &Path) -> Result<Vec<u8>> {
    git_output_bytes(cwd, &["diff", "--binary", "HEAD", "--"])
}

pub fn git_status(cwd: &Path) -> Result<Vec<FileChange>> {
    let output = git_output(cwd, &["status", "--porcelain=v1"])?;
    Ok(output
        .lines()
        .filter_map(parse_status_line)
        .filter(|change| change.path != ".warden" && !change.path.starts_with(".warden/"))
        .collect::<Vec<_>>())
}

pub fn git_output(cwd: &Path, args: &[&str]) -> Result<String> {
    let bytes = git_output_bytes(cwd, args)?;
    String::from_utf8(bytes).context("git output was not valid UTF-8")
}

fn git_output_bytes(cwd: &Path, args: &[&str]) -> Result<Vec<u8>> {
    let output = Command::new("git")
        .args(args)
        .current_dir(cwd)
        .output()
        .with_context(|| format!("failed to run git {}", args.join(" ")))?;
    if output.status.success() {
        Ok(output.stdout)
    } else {
        Err(anyhow::anyhow!(
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }
}

fn parse_status_line(line: &str) -> Option<FileChange> {
    if line.len() < 4 {
        return None;
    }
    let status = line[0..2].trim().to_string();
    let path = line[3..].to_string();
    let path = path
        .split(" -> ")
        .last()
        .unwrap_or(path.as_str())
        .trim_matches('"')
        .to_string();
    Some(FileChange { path, status })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_modified_status() {
        assert_eq!(
            parse_status_line(" M src/main.rs"),
            Some(FileChange {
                path: "src/main.rs".to_string(),
                status: "M".to_string()
            })
        );
    }

    #[test]
    fn parses_rename_target() {
        assert_eq!(
            parse_status_line("R  old.rs -> new.rs"),
            Some(FileChange {
                path: "new.rs".to_string(),
                status: "R".to_string()
            })
        );
    }
}
