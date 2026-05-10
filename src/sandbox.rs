use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::policy::{NetworkMode, Policy, SandboxMode};

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct SandboxReport {
    pub enforced: bool,
    pub provider: Option<String>,
    pub profile_path: Option<PathBuf>,
    pub denied_paths: Vec<PathBuf>,
    pub reason: Option<String>,
}

#[derive(Clone, Debug)]
pub struct ExecSpec {
    pub program: String,
    pub args: Vec<String>,
    pub report: SandboxReport,
}

#[derive(Clone, Debug)]
pub struct SandboxCapability {
    pub enforceable: bool,
    pub provider: Option<String>,
    pub reason: Option<String>,
}

pub fn capability(policy: &Policy) -> SandboxCapability {
    if policy.sandbox == SandboxMode::Off {
        return SandboxCapability {
            enforceable: false,
            provider: None,
            reason: Some("sandbox disabled by policy".to_string()),
        };
    }

    #[cfg(target_os = "macos")]
    {
        if command_exists("sandbox-exec") {
            return SandboxCapability {
                enforceable: true,
                provider: Some("sandbox-exec".to_string()),
                reason: None,
            };
        }
    }

    SandboxCapability {
        enforceable: false,
        provider: None,
        reason: Some("no supported sandbox backend available".to_string()),
    }
}

pub fn prepare(
    command: &[String],
    cwd: &Path,
    receipt_dir: &Path,
    session_id: &str,
    policy: &Policy,
) -> Result<ExecSpec> {
    if command.is_empty() {
        anyhow::bail!("no command provided");
    }

    if policy.sandbox == SandboxMode::Off {
        return Ok(direct(command, "sandbox disabled by policy"));
    }

    #[cfg(target_os = "macos")]
    {
        if command_exists("sandbox-exec") {
            return prepare_macos(command, cwd, receipt_dir, session_id, policy);
        }
    }

    if policy.sandbox == SandboxMode::Enforce {
        anyhow::bail!("no supported sandbox backend is available on this platform");
    }

    Ok(direct(command, "no supported sandbox backend available"))
}

fn direct(command: &[String], reason: &str) -> ExecSpec {
    ExecSpec {
        program: command[0].clone(),
        args: command[1..].to_vec(),
        report: SandboxReport {
            enforced: false,
            provider: None,
            profile_path: None,
            denied_paths: vec![],
            reason: Some(reason.to_string()),
        },
    }
}

#[cfg(target_os = "macos")]
fn prepare_macos(
    command: &[String],
    cwd: &Path,
    receipt_dir: &Path,
    session_id: &str,
    policy: &Policy,
) -> Result<ExecSpec> {
    let denied_paths = policy.secret_paths_abs(cwd);
    let profile = macos_profile(&denied_paths, policy.network);
    let profile_path = receipt_dir.join(format!("{session_id}.sbpl"));
    fs::create_dir_all(receipt_dir)
        .with_context(|| format!("failed to create {}", receipt_dir.display()))?;
    fs::write(&profile_path, profile)
        .with_context(|| format!("failed to write sandbox profile {}", profile_path.display()))?;

    let mut args = vec![
        "-f".to_string(),
        profile_path.to_string_lossy().to_string(),
        "--".to_string(),
        command[0].clone(),
    ];
    args.extend(command[1..].iter().cloned());

    Ok(ExecSpec {
        program: "sandbox-exec".to_string(),
        args,
        report: SandboxReport {
            enforced: true,
            provider: Some("sandbox-exec".to_string()),
            profile_path: Some(profile_path),
            denied_paths,
            reason: None,
        },
    })
}

#[cfg(target_os = "macos")]
fn macos_profile(denied_paths: &[PathBuf], network: NetworkMode) -> String {
    let mut profile = String::from("(version 1)\n(allow default)\n");
    for path in denied_paths {
        let filter = if path.is_dir() {
            format!("(subpath \"{}\")", escape_sbpl(path))
        } else {
            format!("(literal \"{}\")", escape_sbpl(path))
        };
        profile.push_str(&format!("(deny file-read* {filter})\n"));
        profile.push_str(&format!("(deny file-write* {filter})\n"));
    }
    if network == NetworkMode::Deny {
        profile.push_str("(deny network-outbound)\n");
        profile.push_str("(deny network-inbound)\n");
    }
    profile
}

#[cfg(target_os = "macos")]
fn escape_sbpl(path: &Path) -> String {
    path.to_string_lossy()
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
}

fn command_exists(program: &str) -> bool {
    let Some(path) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&path).any(|dir| dir.join(program).is_file())
}
