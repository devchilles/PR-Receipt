use std::cmp::Reverse;
use std::fs;
use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::ValueEnum;
use serde::Serialize;

use crate::receipt::{ReceiptEnvelope, TestStatus};

pub struct HistoryOptions {
    pub receipt_dir: PathBuf,
    pub limit: usize,
    pub format: HistoryFormat,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum HistoryFormat {
    Text,
    Json,
}

#[derive(Serialize)]
struct HistoryEntry<'a> {
    session_id: &'a str,
    started_at: String,
    agent: &'a str,
    files_changed: usize,
    tests: &'static str,
    risk: &'static str,
    verified: bool,
}

pub fn history(options: HistoryOptions) -> Result<()> {
    let mut receipts = load_receipts(options.receipt_dir.join("receipts"))?;
    receipts.sort_by_key(|receipt| Reverse(receipt.body.run.started_at));
    receipts.truncate(options.limit);

    match options.format {
        HistoryFormat::Text => print_text(&receipts),
        HistoryFormat::Json => {
            let entries = receipts.iter().map(history_entry).collect::<Vec<_>>();
            println!("{}", serde_json::to_string_pretty(&entries)?);
        }
    }

    Ok(())
}

fn load_receipts(root: PathBuf) -> Result<Vec<ReceiptEnvelope>> {
    if !root.exists() {
        return Ok(vec![]);
    }

    let mut receipts = Vec::new();
    for entry in
        fs::read_dir(&root).with_context(|| format!("failed to read {}", root.display()))?
    {
        let path = entry?.path().join("receipt.json");
        if !path.is_file() {
            continue;
        }
        receipts.push(ReceiptEnvelope::load(&path)?);
    }
    Ok(receipts)
}

fn print_text(receipts: &[ReceiptEnvelope]) {
    if receipts.is_empty() {
        println!("No receipts found.");
        return;
    }

    println!("PR Receipt History");
    for receipt in receipts {
        let entry = history_entry(receipt);
        println!(
            "{}  risk={}  tests={}  files={}  verified={}  agent={}  session={}",
            entry.started_at,
            entry.risk,
            entry.tests,
            entry.files_changed,
            if entry.verified { "yes" } else { "no" },
            entry.agent,
            entry.session_id
        );
    }
}

fn history_entry(receipt: &ReceiptEnvelope) -> HistoryEntry<'_> {
    HistoryEntry {
        session_id: &receipt.body.run.session_id,
        started_at: receipt.body.run.started_at.to_rfc3339(),
        agent: &receipt.body.run.agent,
        files_changed: receipt.body.git.files_changed.len(),
        tests: test_status(receipt.body.tests.status),
        risk: receipt.body.risk.level.as_str(),
        verified: receipt.verify(),
    }
}

fn test_status(status: TestStatus) -> &'static str {
    match status {
        TestStatus::Passed => "passed",
        TestStatus::Failed => "failed",
        TestStatus::NotRun => "not-run",
        TestStatus::Unknown => "unknown",
    }
}
