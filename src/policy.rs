use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use clap::ValueEnum;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum SandboxMode {
    Auto,
    Off,
    Enforce,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum NetworkMode {
    Allow,
    Deny,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Policy {
    pub sandbox: SandboxMode,
    pub network: NetworkMode,
    pub secret_paths: Vec<String>,
    pub dependency_files: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct PolicyOverlay {
    sandbox: Option<SandboxMode>,
    network: Option<NetworkMode>,
    secret_paths: Option<Vec<String>>,
    dependency_files: Option<Vec<String>>,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            sandbox: SandboxMode::Auto,
            network: NetworkMode::Allow,
            secret_paths: vec![
                "~/.aws".to_string(),
                "~/.ssh".to_string(),
                "~/.config/gcloud".to_string(),
                "~/.docker/config.json".to_string(),
                ".env".to_string(),
                ".env.local".to_string(),
                ".env.production".to_string(),
                ".npmrc".to_string(),
                ".pypirc".to_string(),
            ],
            dependency_files: vec![
                "package.json".to_string(),
                "package-lock.json".to_string(),
                "pnpm-lock.yaml".to_string(),
                "yarn.lock".to_string(),
                "bun.lockb".to_string(),
                "Cargo.toml".to_string(),
                "Cargo.lock".to_string(),
                "pyproject.toml".to_string(),
                "poetry.lock".to_string(),
                "requirements.txt".to_string(),
                "requirements-dev.txt".to_string(),
                "Pipfile".to_string(),
                "Pipfile.lock".to_string(),
                "go.mod".to_string(),
                "go.sum".to_string(),
            ],
        }
    }
}

impl Policy {
    pub fn load(path: Option<&Path>) -> Result<Self> {
        let mut policy = Self::default();
        if let Some(path) = path {
            let text = fs::read_to_string(path)
                .with_context(|| format!("failed to read policy file {}", path.display()))?;
            let overlay: PolicyOverlay = serde_json::from_str(&text)
                .with_context(|| format!("failed to parse JSON policy {}", path.display()))?;
            if let Some(sandbox) = overlay.sandbox {
                policy.sandbox = sandbox;
            }
            if let Some(network) = overlay.network {
                policy.network = network;
            }
            if let Some(secret_paths) = overlay.secret_paths {
                policy.secret_paths = secret_paths;
            }
            if let Some(dependency_files) = overlay.dependency_files {
                policy.dependency_files = dependency_files;
            }
        }
        Ok(policy)
    }

    pub fn load_effective(
        path: Option<&Path>,
        sandbox: Option<SandboxMode>,
        network: Option<NetworkMode>,
    ) -> Result<Self> {
        let mut policy = Self::load(path)?;
        if let Some(sandbox) = sandbox {
            policy.sandbox = sandbox;
        }
        if let Some(network) = network {
            policy.network = network;
        }
        Ok(policy)
    }

    pub fn secret_paths_abs(&self, cwd: &Path) -> Vec<PathBuf> {
        self.secret_paths
            .iter()
            .map(|path| expand_path(path, cwd))
            .collect()
    }

    pub fn is_dependency_file(&self, path: &str) -> bool {
        let normalized = path.replace('\\', "/");
        self.dependency_files.iter().any(|candidate| {
            normalized == *candidate
                || normalized.ends_with(&format!("/{candidate}"))
                || glob_like_match(candidate, &normalized)
        })
    }
}

impl SandboxMode {
    pub fn as_str(self) -> &'static str {
        match self {
            SandboxMode::Auto => "auto",
            SandboxMode::Off => "off",
            SandboxMode::Enforce => "enforce",
        }
    }
}

impl NetworkMode {
    pub fn as_str(self) -> &'static str {
        match self {
            NetworkMode::Allow => "allow",
            NetworkMode::Deny => "deny",
        }
    }
}

fn expand_path(path: &str, cwd: &Path) -> PathBuf {
    if let Some(rest) = path.strip_prefix("~/") {
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home).join(rest);
        }
    }

    let path = PathBuf::from(path);
    if path.is_absolute() {
        path
    } else {
        cwd.join(path)
    }
}

fn glob_like_match(pattern: &str, path: &str) -> bool {
    if !pattern.contains('*') {
        return false;
    }

    let mut remaining = path;
    for part in pattern.split('*') {
        if part.is_empty() {
            continue;
        }
        match remaining.find(part) {
            Some(index) => remaining = &remaining[index + part.len()..],
            None => return false,
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_nested_dependency_files() {
        let policy = Policy::default();
        assert!(policy.is_dependency_file("package.json"));
        assert!(policy.is_dependency_file("apps/web/Cargo.lock"));
        assert!(!policy.is_dependency_file("src/main.rs"));
    }

    #[test]
    fn expands_repo_relative_secret_paths() {
        let policy = Policy {
            secret_paths: vec![".env".to_string()],
            ..Policy::default()
        };
        assert_eq!(
            policy.secret_paths_abs(Path::new("/tmp/repo")),
            vec![PathBuf::from("/tmp/repo/.env")]
        );
    }
}
