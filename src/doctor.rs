use std::path::PathBuf;

use anyhow::{Context, Result};

use crate::git::GitState;
use crate::policy::{NetworkMode, Policy, SandboxMode};
use crate::sandbox;

pub struct DoctorOptions {
    pub policy_path: Option<PathBuf>,
    pub sandbox: Option<SandboxMode>,
    pub network: Option<NetworkMode>,
}

pub fn doctor(options: DoctorOptions) -> Result<i32> {
    let cwd = std::env::current_dir().context("failed to read current directory")?;
    let policy = Policy::load_effective(
        options.policy_path.as_deref(),
        options.sandbox,
        options.network,
    )?;
    let git = GitState::detect(&cwd);
    let sandbox = sandbox::capability(&policy);

    println!("Warden Doctor");
    println!("CWD: {}", cwd.display());
    println!(
        "Policy: sandbox={}, network={}",
        policy.sandbox.as_str(),
        policy.network.as_str()
    );
    println!("Secret paths protected: {}", policy.secret_paths.len());
    println!(
        "Dependency files watched: {}",
        policy.dependency_files.len()
    );

    if git.is_repo {
        println!(
            "Git: repo detected{}",
            git.repo_root
                .as_ref()
                .map(|path| format!(" at {}", path.display()))
                .unwrap_or_default()
        );
        println!(
            "Git working tree: {}",
            if git.dirty { "dirty" } else { "clean" }
        );
    } else {
        println!("Git: no repo detected; Warden will use filesystem snapshots");
    }

    if sandbox.enforceable {
        println!(
            "Sandbox: enforceable via {}",
            sandbox.provider.as_deref().unwrap_or("available backend")
        );
    } else {
        println!(
            "Sandbox: observe-only ({})",
            sandbox.reason.as_deref().unwrap_or("not enforceable")
        );
    }

    if policy.network == NetworkMode::Deny && !sandbox.enforceable {
        println!("Network: deny requested but no sandbox backend can enforce it");
    }

    let enforce_missing = policy.sandbox == SandboxMode::Enforce && !sandbox.enforceable;
    Ok(if enforce_missing { 2 } else { 0 })
}
