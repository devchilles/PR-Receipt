use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::git::FileChange;

pub const RECEIPT_SCHEMA_VERSION: &str = "warden.receipt/v1";

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ReceiptEnvelope {
    pub body: ReceiptBody,
    pub signature: ReceiptSignature,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ReceiptBody {
    pub schema_version: String,
    #[serde(default)]
    pub tool: ToolRecord,
    pub run: RunRecord,
    pub git: GitRecord,
    #[serde(default)]
    pub policy: PolicyRecord,
    pub tests: TestRecord,
    pub dependencies: DependencyRecord,
    pub secrets: SecretRecord,
    pub network: NetworkRecord,
    pub reproducibility: ReproducibilityRecord,
    pub risk: RiskRecord,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ToolRecord {
    pub name: String,
    pub version: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct RunRecord {
    pub session_id: String,
    pub agent: String,
    pub command: Vec<String>,
    pub cwd: PathBuf,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub duration_ms: u128,
    pub exit_code: Option<i32>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct GitRecord {
    pub is_repo: bool,
    pub repo_root: Option<PathBuf>,
    pub head_before: Option<String>,
    pub head_after: Option<String>,
    pub dirty_before: bool,
    pub dirty_after: bool,
    pub files_changed: Vec<FileChange>,
    pub patch_sha256: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct TestRecord {
    pub detected: bool,
    pub command: Option<String>,
    pub status: TestStatus,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum TestStatus {
    Passed,
    Failed,
    NotRun,
    Unknown,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct DependencyRecord {
    pub changed: bool,
    pub files: Vec<String>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct PolicyRecord {
    pub sandbox: String,
    pub network: String,
    pub secret_paths: Vec<String>,
    pub dependency_files: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct SecretRecord {
    pub sandbox_enforced: bool,
    pub sandbox_provider: Option<String>,
    #[serde(default)]
    pub sandbox_reason: Option<String>,
    pub denied_paths: Vec<PathBuf>,
    pub canary_leaks: Vec<CanaryLeak>,
    pub summary: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct CanaryLeak {
    pub location: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct NetworkRecord {
    pub policy: String,
    pub observation: String,
    pub egress_hosts: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ReproducibilityRecord {
    pub replay_bundle: Option<PathBuf>,
    pub replay_bundle_sha256: Option<String>,
    pub replay_available: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct RiskRecord {
    pub level: RiskLevel,
    pub reasons: Vec<String>,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum RiskLevel {
    Low,
    Medium,
    High,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ReceiptSignature {
    pub algorithm: String,
    pub digest: String,
}

impl Default for ToolRecord {
    fn default() -> Self {
        Self {
            name: "warden".to_string(),
            version: "unknown".to_string(),
        }
    }
}

impl ReceiptEnvelope {
    pub fn seal(body: ReceiptBody) -> Result<Self> {
        let digest = digest_body(&body)?;
        Ok(Self {
            body,
            signature: ReceiptSignature {
                algorithm: "sha256".to_string(),
                digest,
            },
        })
    }

    pub fn load(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path)
            .with_context(|| format!("failed to read receipt {}", path.display()))?;
        serde_json::from_str(&text)
            .with_context(|| format!("failed to parse receipt {}", path.display()))
    }

    pub fn write_pretty(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("failed to create {}", parent.display()))?;
        }
        let text = serde_json::to_string_pretty(self)?;
        fs::write(path, format!("{text}\n"))
            .with_context(|| format!("failed to write receipt {}", path.display()))
    }

    pub fn verify(&self) -> bool {
        if self.signature.algorithm != "sha256" {
            return false;
        }
        digest_body(&self.body)
            .map(|digest| digest == self.signature.digest)
            .unwrap_or(false)
    }

    pub fn format_text(&self) -> String {
        let body = &self.body;
        let tests = match body.tests.status {
            TestStatus::Passed => "passed".to_string(),
            TestStatus::Failed => "failed".to_string(),
            TestStatus::NotRun => "not run".to_string(),
            TestStatus::Unknown => "unknown".to_string(),
        };
        let deps = if body.dependencies.changed {
            "yes"
        } else {
            "no"
        };
        let replay = if body.reproducibility.replay_available {
            "yes"
        } else {
            "no"
        };
        let verification = if self.verify() {
            "sha256 OK"
        } else {
            "sha256 FAILED"
        };

        format!(
            "PR Receipt\nTool: {} {}\nAgent: {}\nFiles changed: {}\nTests run: {}\nSecrets: {}\nNetwork: {}, {}\nDependencies changed: {}\nRisk score: {}\nReproducible replay: {}\nVerification: {}\n",
            body.tool.name,
            body.tool.version,
            body.run.agent,
            body.git.files_changed.len(),
            tests,
            body.secrets.summary,
            body.network.policy,
            body.network.observation,
            deps,
            body.risk.level.as_str(),
            replay,
            verification
        )
    }

    pub fn format_markdown(&self) -> String {
        let body = &self.body;
        let verification = if self.verify() { "OK" } else { "FAILED" };
        let test_label = match body.tests.status {
            TestStatus::Passed => "passed",
            TestStatus::Failed => "failed",
            TestStatus::NotRun => "not run",
            TestStatus::Unknown => "unknown",
        };
        let deps = if body.dependencies.changed {
            "yes"
        } else {
            "no"
        };
        let replay = if body.reproducibility.replay_available {
            "yes"
        } else {
            "no"
        };

        let mut markdown = format!(
            "### Verified by Warden\n\n| Check | Result |\n| --- | --- |\n| Tool | `{} {}` |\n| Agent | `{}` |\n| Command | `{}` |\n| Files changed | `{}` |\n| Tests | `{}` |\n| Secrets | {} |\n| Network | `{}` / `{}` |\n| Dependencies changed | `{}` |\n| Risk score | `{}` |\n| Reproducible replay | `{}` |\n| Receipt verification | `{}` |\n\n",
            body.tool.name,
            body.tool.version,
            body.run.agent,
            escape_markdown(&body.run.command.join(" ")),
            body.git.files_changed.len(),
            test_label,
            escape_markdown(&body.secrets.summary),
            body.network.policy,
            body.network.observation,
            deps,
            body.risk.level.as_str(),
            replay,
            verification
        );

        if !body.git.files_changed.is_empty() {
            markdown.push_str("<details><summary>Changed files</summary>\n\n");
            for change in body.git.files_changed.iter().take(25) {
                markdown.push_str(&format!(
                    "- `{}` `{}`\n",
                    escape_markdown(&change.status),
                    escape_markdown(&change.path)
                ));
            }
            if body.git.files_changed.len() > 25 {
                markdown.push_str(&format!(
                    "- ... and {} more\n",
                    body.git.files_changed.len() - 25
                ));
            }
            markdown.push_str("\n</details>\n\n");
        }

        if body.dependencies.changed {
            markdown.push_str("<details><summary>Dependency files</summary>\n\n");
            for file in &body.dependencies.files {
                markdown.push_str(&format!("- `{}`\n", escape_markdown(file)));
            }
            markdown.push_str("\n</details>\n\n");
        }

        if let Some(reason) = &body.secrets.sandbox_reason {
            markdown.push_str(&format!(
                "<sub>Sandbox note: {}</sub>\n\n",
                escape_markdown(reason)
            ));
        }

        if !body.risk.reasons.is_empty() {
            markdown.push_str("<details><summary>Risk notes</summary>\n\n");
            for reason in &body.risk.reasons {
                markdown.push_str(&format!("- {}\n", escape_markdown(reason)));
            }
            markdown.push_str("\n</details>\n");
        }

        markdown
    }
}

impl RiskLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            RiskLevel::Low => "low",
            RiskLevel::Medium => "medium",
            RiskLevel::High => "high",
        }
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn digest_body(body: &ReceiptBody) -> Result<String> {
    let bytes = serde_json::to_vec(body)?;
    Ok(sha256_hex(&bytes))
}

fn escape_markdown(value: &str) -> String {
    value.replace('|', "\\|")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_body() -> ReceiptBody {
        ReceiptBody {
            schema_version: RECEIPT_SCHEMA_VERSION.to_string(),
            tool: ToolRecord {
                name: "warden".to_string(),
                version: "1.0.0".to_string(),
            },
            run: RunRecord {
                session_id: "session".to_string(),
                agent: "Codex".to_string(),
                command: vec!["true".to_string()],
                cwd: PathBuf::from("/tmp/repo"),
                started_at: Utc::now(),
                finished_at: Utc::now(),
                duration_ms: 1,
                exit_code: Some(0),
            },
            git: GitRecord {
                is_repo: true,
                repo_root: Some(PathBuf::from("/tmp/repo")),
                head_before: Some("abc".to_string()),
                head_after: Some("abc".to_string()),
                dirty_before: false,
                dirty_after: true,
                files_changed: vec![],
                patch_sha256: Some("hash".to_string()),
            },
            policy: PolicyRecord {
                sandbox: "auto".to_string(),
                network: "allow".to_string(),
                secret_paths: vec![],
                dependency_files: vec![],
            },
            tests: TestRecord {
                detected: true,
                command: Some("cargo test".to_string()),
                status: TestStatus::Passed,
            },
            dependencies: DependencyRecord {
                changed: false,
                files: vec![],
            },
            secrets: SecretRecord {
                sandbox_enforced: true,
                sandbox_provider: Some("sandbox-exec".to_string()),
                sandbox_reason: None,
                denied_paths: vec![],
                canary_leaks: vec![],
                summary: "sandbox enforced, no canary leaks".to_string(),
            },
            network: NetworkRecord {
                policy: "allow".to_string(),
                observation: "not observed".to_string(),
                egress_hosts: vec![],
            },
            reproducibility: ReproducibilityRecord {
                replay_bundle: Some(PathBuf::from(".warden/receipts/session")),
                replay_bundle_sha256: Some("hash".to_string()),
                replay_available: true,
            },
            risk: RiskRecord {
                level: RiskLevel::Low,
                reasons: vec![],
            },
        }
    }

    #[test]
    fn sealed_receipt_verifies() {
        let receipt = ReceiptEnvelope::seal(sample_body()).unwrap();
        assert!(receipt.verify());
    }

    #[test]
    fn tampered_receipt_fails_verification() {
        let mut receipt = ReceiptEnvelope::seal(sample_body()).unwrap();
        receipt.body.run.agent = "Other".to_string();
        assert!(!receipt.verify());
    }

    #[test]
    fn markdown_includes_reviewer_details() {
        let mut body = sample_body();
        body.git.files_changed = vec![FileChange {
            path: "Cargo.toml".to_string(),
            status: "M".to_string(),
        }];
        body.dependencies = DependencyRecord {
            changed: true,
            files: vec!["Cargo.toml".to_string()],
        };
        let receipt = ReceiptEnvelope::seal(body).unwrap();
        let markdown = receipt.format_markdown();

        assert!(markdown.contains("Changed files"));
        assert!(markdown.contains("Dependency files"));
        assert!(markdown.contains("Cargo.toml"));
    }
}
