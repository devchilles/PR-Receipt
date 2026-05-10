use std::collections::BTreeSet;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Instant;

use anyhow::{Context, Result};
use chrono::Utc;
use uuid::Uuid;
use walkdir::WalkDir;

use crate::fs_snapshot::Snapshot;
use crate::git::{self, FileChange, GitState};
use crate::policy::{NetworkMode, Policy, SandboxMode};
use crate::receipt::{
    sha256_hex, CanaryLeak, DependencyRecord, GitRecord, NetworkRecord, PolicyRecord, ReceiptBody,
    ReceiptEnvelope, ReproducibilityRecord, RiskLevel, RiskRecord, RunRecord, SecretRecord,
    TestRecord, TestStatus, ToolRecord, RECEIPT_SCHEMA_VERSION,
};
use crate::sandbox;

pub struct RunOptions {
    pub receipt_dir: PathBuf,
    pub policy_path: Option<PathBuf>,
    pub agent: Option<String>,
    pub sandbox: Option<SandboxMode>,
    pub network: Option<NetworkMode>,
    pub command: Vec<String>,
}

pub fn execute(options: RunOptions) -> Result<i32> {
    if options.command.is_empty() {
        anyhow::bail!("no command provided after --");
    }

    let cwd = std::env::current_dir().context("failed to read current directory")?;
    let receipt_dir = absolutize(&options.receipt_dir, &cwd);
    let receipts_root = receipt_dir.join("receipts");
    fs::create_dir_all(&receipts_root)
        .with_context(|| format!("failed to create {}", receipts_root.display()))?;

    let policy = Policy::load_effective(
        options.policy_path.as_deref(),
        options.sandbox,
        options.network,
    )?;

    let session_id = Uuid::new_v4().to_string();
    let session_dir = receipts_root.join(&session_id);
    fs::create_dir_all(&session_dir)
        .with_context(|| format!("failed to create {}", session_dir.display()))?;

    let before_git = GitState::detect(&cwd);
    let before_snapshot = if before_git.is_repo {
        None
    } else {
        Some(Snapshot::capture(&cwd)?)
    };

    let canaries = Canaries::new(&session_id, &receipt_dir);
    let exec = sandbox::prepare(&options.command, &cwd, &receipts_root, &session_id, &policy)?;

    let started_at = Utc::now();
    let timer = Instant::now();
    let output = run_child(&exec.program, &exec.args, &cwd, &canaries.env)?;
    let duration_ms = timer.elapsed().as_millis();
    let finished_at = Utc::now();

    let after_git = GitState::detect(&cwd);
    let files_changed = if after_git.is_repo {
        after_git.files.clone()
    } else if let Some(before_snapshot) = before_snapshot {
        let after_snapshot = Snapshot::capture(&cwd)?;
        before_snapshot.diff(&after_snapshot)
    } else {
        vec![]
    };

    let replay = write_replay_bundle(&cwd, &session_dir, &after_git, &files_changed)?;
    let canary_leaks = scan_canary_leaks(&cwd, &files_changed, &output, &canaries.values)?;
    let dependencies = dependency_record(&files_changed, &policy);
    let tests = detect_tests(&options.command, output.exit_code);
    let risk = risk_record(
        output.exit_code,
        before_git.dirty,
        &dependencies,
        &canary_leaks,
        exec.report.enforced,
        tests.status,
    );

    let body = ReceiptBody {
        schema_version: RECEIPT_SCHEMA_VERSION.to_string(),
        tool: ToolRecord {
            name: "warden".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
        },
        run: RunRecord {
            session_id: session_id.clone(),
            agent: options
                .agent
                .unwrap_or_else(|| detect_agent(&options.command).to_string()),
            command: options.command,
            cwd: cwd.clone(),
            started_at,
            finished_at,
            duration_ms,
            exit_code: output.exit_code,
        },
        git: GitRecord {
            is_repo: after_git.is_repo,
            repo_root: after_git.repo_root,
            head_before: before_git.head,
            head_after: after_git.head,
            dirty_before: before_git.dirty,
            dirty_after: after_git.dirty,
            files_changed,
            patch_sha256: replay.patch_sha256,
        },
        policy: PolicyRecord {
            sandbox: policy.sandbox.as_str().to_string(),
            network: policy.network.as_str().to_string(),
            secret_paths: policy.secret_paths.clone(),
            dependency_files: policy.dependency_files.clone(),
        },
        tests,
        dependencies,
        secrets: SecretRecord {
            sandbox_enforced: exec.report.enforced,
            sandbox_provider: exec.report.provider.clone(),
            sandbox_reason: exec.report.reason.clone(),
            denied_paths: exec.report.denied_paths.clone(),
            canary_leaks: canary_leaks.clone(),
            summary: secret_summary(
                exec.report.enforced,
                exec.report.provider.as_deref(),
                &canary_leaks,
            ),
        },
        network: NetworkRecord {
            policy: match policy.network {
                NetworkMode::Allow => "allow".to_string(),
                NetworkMode::Deny => "deny".to_string(),
            },
            observation: if policy.network == NetworkMode::Deny && exec.report.enforced {
                "blocked by sandbox policy".to_string()
            } else {
                "not observed".to_string()
            },
            egress_hosts: vec![],
        },
        reproducibility: ReproducibilityRecord {
            replay_bundle: Some(session_dir.clone()),
            replay_bundle_sha256: Some(hash_directory(&session_dir)?),
            replay_available: replay.available,
        },
        risk,
    };

    let receipt = ReceiptEnvelope::seal(body)?;
    let receipt_path = session_dir.join("receipt.json");
    receipt.write_pretty(&receipt_path)?;
    receipt.write_pretty(&receipt_dir.join("last-receipt.json"))?;
    eprintln!("warden: wrote receipt {}", receipt_path.display());

    Ok(output.exit_code.unwrap_or(1))
}

struct ChildOutput {
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    exit_code: Option<i32>,
}

struct Canaries {
    env: Vec<(String, String)>,
    values: Vec<String>,
}

impl Canaries {
    fn new(session_id: &str, receipt_dir: &Path) -> Self {
        let token = format!("WARDEN_CANARY_{}", Uuid::new_v4().simple());
        let mut env = vec![
            ("WARDEN".to_string(), "1".to_string()),
            ("WARDEN_SESSION_ID".to_string(), session_id.to_string()),
            (
                "WARDEN_RECEIPT_DIR".to_string(),
                receipt_dir.to_string_lossy().to_string(),
            ),
            ("WARDEN_CANARY_TOKEN".to_string(), token.clone()),
        ];
        let mut values = vec![token.clone()];

        for key in [
            "AWS_ACCESS_KEY_ID",
            "AWS_SECRET_ACCESS_KEY",
            "GITHUB_TOKEN",
            "NPM_TOKEN",
            "PYPI_TOKEN",
        ] {
            if std::env::var_os(key).is_none() {
                let value = format!("{token}_{key}");
                env.push((key.to_string(), value.clone()));
                values.push(value);
            }
        }

        Self { env, values }
    }
}

struct ReplayResult {
    available: bool,
    patch_sha256: Option<String>,
}

fn run_child(
    program: &str,
    args: &[String],
    cwd: &Path,
    env: &[(String, String)],
) -> Result<ChildOutput> {
    let mut command = Command::new(program);
    command
        .args(args)
        .current_dir(cwd)
        .envs(env.iter().map(|(key, value)| (key, value)))
        .stdin(Stdio::inherit())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = command
        .spawn()
        .with_context(|| format!("failed to spawn {program}"))?;
    let stdout = child.stdout.take().context("failed to capture stdout")?;
    let stderr = child.stderr.take().context("failed to capture stderr")?;

    let stdout_handle = thread::spawn(move || tee_stream(stdout, std::io::stdout()));
    let stderr_handle = thread::spawn(move || tee_stream(stderr, std::io::stderr()));
    let status = child.wait().context("failed to wait for child process")?;
    let stdout = stdout_handle
        .join()
        .map_err(|_| anyhow::anyhow!("stdout capture thread panicked"))??;
    let stderr = stderr_handle
        .join()
        .map_err(|_| anyhow::anyhow!("stderr capture thread panicked"))??;

    Ok(ChildOutput {
        stdout,
        stderr,
        exit_code: status.code(),
    })
}

fn tee_stream<R, W>(mut reader: R, writer: W) -> Result<Vec<u8>>
where
    R: Read,
    W: Write,
{
    let writer = Arc::new(Mutex::new(writer));
    let mut captured = Vec::new();
    let mut buffer = [0_u8; 8192];
    loop {
        let count = reader.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        {
            let mut writer = writer
                .lock()
                .map_err(|_| anyhow::anyhow!("output writer lock poisoned"))?;
            writer.write_all(&buffer[..count])?;
            writer.flush()?;
        }
        if captured.len() < 1_048_576 {
            let remaining = 1_048_576 - captured.len();
            captured.extend_from_slice(&buffer[..count.min(remaining)]);
        }
    }
    Ok(captured)
}

fn write_replay_bundle(
    cwd: &Path,
    session_dir: &Path,
    git: &GitState,
    files_changed: &[FileChange],
) -> Result<ReplayResult> {
    let mut patch_sha256 = None;
    let mut available = false;

    if git.is_repo && git.head.is_some() {
        match git::patch(cwd) {
            Ok(patch) => {
                let patch_path = session_dir.join("changes.patch");
                fs::write(&patch_path, &patch).with_context(|| {
                    format!("failed to write replay patch {}", patch_path.display())
                })?;
                patch_sha256 = Some(sha256_hex(&patch));
                available = true;
            }
            Err(error) => {
                fs::write(session_dir.join("changes.patch.error"), error.to_string())?;
            }
        }
    }

    copy_untracked_files(cwd, session_dir, files_changed)?;
    write_replay_script(session_dir)?;

    Ok(ReplayResult {
        available,
        patch_sha256,
    })
}

fn copy_untracked_files(
    cwd: &Path,
    session_dir: &Path,
    files_changed: &[FileChange],
) -> Result<()> {
    for change in files_changed.iter().filter(|change| change.status == "??") {
        let source = cwd.join(&change.path);
        if !source.is_file() {
            continue;
        }
        let metadata = fs::metadata(&source)?;
        if metadata.len() > 5 * 1024 * 1024 {
            continue;
        }
        let destination = session_dir.join("untracked").join(&change.path);
        if let Some(parent) = destination.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::copy(&source, &destination).with_context(|| {
            format!(
                "failed to copy untracked file {} into replay bundle",
                source.display()
            )
        })?;
    }
    Ok(())
}

fn write_replay_script(session_dir: &Path) -> Result<()> {
    let script = r#"#!/usr/bin/env sh
set -eu

if [ -s changes.patch ]; then
  git apply --index changes.patch || git apply changes.patch
fi

if [ -d untracked ]; then
  cp -R untracked/. .
fi
"#;
    let path = session_dir.join("replay.sh");
    fs::write(&path, script).with_context(|| format!("failed to write {}", path.display()))?;
    Ok(())
}

fn hash_directory(dir: &Path) -> Result<String> {
    let mut files = Vec::new();
    for entry in WalkDir::new(dir) {
        let entry = entry?;
        if entry.file_type().is_file() {
            files.push(entry.path().to_path_buf());
        }
    }
    files.sort();

    let mut bytes = Vec::new();
    for file in files {
        let rel = file.strip_prefix(dir).unwrap_or(&file).to_string_lossy();
        bytes.extend_from_slice(rel.as_bytes());
        bytes.push(0);
        bytes.extend_from_slice(&fs::read(&file)?);
        bytes.push(0);
    }
    Ok(sha256_hex(&bytes))
}

fn scan_canary_leaks(
    cwd: &Path,
    files_changed: &[FileChange],
    output: &ChildOutput,
    canaries: &[String],
) -> Result<Vec<CanaryLeak>> {
    let mut locations = BTreeSet::new();
    scan_bytes("stdout", &output.stdout, canaries, &mut locations);
    scan_bytes("stderr", &output.stderr, canaries, &mut locations);

    for change in files_changed {
        let path = cwd.join(&change.path);
        if !path.is_file() {
            continue;
        }
        let metadata = fs::metadata(&path)?;
        if metadata.len() > 1_048_576 {
            continue;
        }
        let bytes = fs::read(&path)?;
        scan_bytes(&change.path, &bytes, canaries, &mut locations);
    }

    Ok(locations
        .into_iter()
        .map(|location| CanaryLeak { location })
        .collect())
}

fn scan_bytes(location: &str, bytes: &[u8], canaries: &[String], locations: &mut BTreeSet<String>) {
    let text = String::from_utf8_lossy(bytes);
    if canaries.iter().any(|canary| text.contains(canary)) {
        locations.insert(location.to_string());
    }
}

fn dependency_record(files_changed: &[FileChange], policy: &Policy) -> DependencyRecord {
    let mut files = files_changed
        .iter()
        .filter(|change| policy.is_dependency_file(&change.path))
        .map(|change| change.path.clone())
        .collect::<Vec<_>>();
    files.sort();
    files.dedup();
    DependencyRecord {
        changed: !files.is_empty(),
        files,
    }
}

fn detect_tests(command: &[String], exit_code: Option<i32>) -> TestRecord {
    let command_text = command.join(" ");
    let lower_tokens = command
        .iter()
        .flat_map(|part| part.split(|ch: char| ch.is_whitespace() || ch == '&' || ch == ';'))
        .map(|part| part.trim_matches(|ch: char| !ch.is_alphanumeric() && ch != '-'))
        .map(|part| part.to_ascii_lowercase())
        .collect::<Vec<_>>();

    let detected = lower_tokens.iter().any(|token| {
        matches!(
            token.as_str(),
            "test"
                | "pytest"
                | "cargo-test"
                | "jest"
                | "vitest"
                | "mocha"
                | "go-test"
                | "gradle-test"
        ) || token.ends_with("test")
    });

    let status = if detected {
        match exit_code {
            Some(0) => TestStatus::Passed,
            Some(_) => TestStatus::Failed,
            None => TestStatus::Unknown,
        }
    } else {
        TestStatus::NotRun
    };

    TestRecord {
        detected,
        command: detected.then_some(command_text),
        status,
    }
}

fn risk_record(
    exit_code: Option<i32>,
    dirty_before: bool,
    dependencies: &DependencyRecord,
    canary_leaks: &[CanaryLeak],
    sandbox_enforced: bool,
    test_status: TestStatus,
) -> RiskRecord {
    let mut level = RiskLevel::Low;
    let mut reasons = Vec::new();

    if exit_code != Some(0) {
        level = RiskLevel::High;
        reasons.push("wrapped command exited unsuccessfully".to_string());
    }
    if !canary_leaks.is_empty() {
        level = RiskLevel::High;
        reasons.push("canary secret value appeared in output or changed files".to_string());
    }
    if test_status == TestStatus::Failed {
        level = RiskLevel::High;
        reasons.push("detected test command failed".to_string());
    }
    if dependencies.changed && level != RiskLevel::High {
        level = RiskLevel::Medium;
        reasons.push("dependency manifest or lockfile changed".to_string());
    }
    if dirty_before && level != RiskLevel::High {
        level = RiskLevel::Medium;
        reasons.push("repository was dirty before warden started".to_string());
    }
    if !sandbox_enforced && level == RiskLevel::Low {
        level = RiskLevel::Medium;
        reasons.push("sandbox backend was not enforced".to_string());
    }
    if test_status == TestStatus::NotRun && level == RiskLevel::Low {
        level = RiskLevel::Medium;
        reasons.push("no test command detected".to_string());
    }

    RiskRecord { level, reasons }
}

fn secret_summary(enforced: bool, provider: Option<&str>, leaks: &[CanaryLeak]) -> String {
    if !leaks.is_empty() {
        return format!("canary leak detected in {} location(s)", leaks.len());
    }
    if enforced {
        format!(
            "{} enforced, no canary leaks",
            provider.unwrap_or("sandbox")
        )
    } else {
        "observe-only, no canary leaks".to_string()
    }
}

fn detect_agent(command: &[String]) -> &'static str {
    let joined = command.join(" ").to_ascii_lowercase();
    if joined.contains("codex") {
        "Codex"
    } else if joined.contains("claude") {
        "Claude"
    } else if joined.contains("aider") {
        "Aider"
    } else if joined.contains("cursor") {
        "Cursor"
    } else if joined.contains("opencode") {
        "OpenCode"
    } else {
        "Unknown"
    }
}

fn absolutize(path: &Path, cwd: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        cwd.join(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_common_test_commands() {
        assert_eq!(
            detect_tests(&["cargo".to_string(), "test".to_string()], Some(0)).status,
            TestStatus::Passed
        );
        assert_eq!(
            detect_tests(&["pytest".to_string()], Some(1)).status,
            TestStatus::Failed
        );
        assert_eq!(
            detect_tests(&["echo".to_string(), "hello".to_string()], Some(0)).status,
            TestStatus::NotRun
        );
    }

    #[test]
    fn dependency_record_uses_policy() {
        let files = vec![
            FileChange {
                path: "src/main.rs".to_string(),
                status: "M".to_string(),
            },
            FileChange {
                path: "Cargo.lock".to_string(),
                status: "M".to_string(),
            },
        ];
        let record = dependency_record(&files, &Policy::default());
        assert!(record.changed);
        assert_eq!(record.files, vec!["Cargo.lock"]);
    }

    #[test]
    fn canary_scan_finds_output_leaks() {
        let output = ChildOutput {
            stdout: b"hello WARDEN_CANARY_x".to_vec(),
            stderr: vec![],
            exit_code: Some(0),
        };
        let leaks = scan_canary_leaks(
            Path::new("/tmp"),
            &[],
            &output,
            &["WARDEN_CANARY_x".to_string()],
        )
        .unwrap();
        assert_eq!(leaks.len(), 1);
        assert_eq!(leaks[0].location, "stdout");
    }
}
