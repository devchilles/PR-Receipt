use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use anyhow::{Context, Result};

use crate::receipt::ReceiptEnvelope;

pub struct GithubCommentOptions {
    pub receipt_path: PathBuf,
    pub pr: Option<String>,
    pub dry_run: bool,
}

pub fn github_comment(options: GithubCommentOptions) -> Result<()> {
    let receipt = ReceiptEnvelope::load(&options.receipt_path)?;
    let body = receipt.format_markdown();

    if options.dry_run {
        print!("{body}");
        return Ok(());
    }

    let pr = match options.pr {
        Some(pr) => pr,
        None => current_pr_number()?,
    };

    let mut child = Command::new("gh")
        .args(["pr", "comment", &pr, "--body-file", "-"])
        .stdin(Stdio::piped())
        .spawn()
        .context("failed to spawn gh; install GitHub CLI or use --dry-run")?;

    child
        .stdin
        .as_mut()
        .context("failed to open gh stdin")?
        .write_all(body.as_bytes())
        .context("failed to write comment body to gh")?;

    let status = child.wait().context("failed waiting for gh")?;
    if !status.success() {
        anyhow::bail!("gh pr comment failed with status {status}");
    }
    Ok(())
}

fn current_pr_number() -> Result<String> {
    let output = Command::new("gh")
        .args(["pr", "view", "--json", "number", "-q", ".number"])
        .output()
        .context("failed to run gh pr view; pass --pr or use --dry-run")?;
    if !output.status.success() {
        anyhow::bail!(
            "gh pr view failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    let number = String::from_utf8(output.stdout)?.trim().to_string();
    if number.is_empty() {
        anyhow::bail!("gh did not return a PR number");
    }
    Ok(number)
}
