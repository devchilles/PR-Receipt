use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand, ValueEnum};

use crate::comment::{github_comment, GithubCommentOptions};
use crate::doctor::{doctor, DoctorOptions};
use crate::history::{history, HistoryFormat, HistoryOptions};
use crate::init::{init_project, InitOptions};
use crate::policy::{NetworkMode, SandboxMode};
use crate::receipt::ReceiptEnvelope;
use crate::run::{execute, RunOptions};

#[derive(Debug, Parser)]
#[command(name = "warden")]
#[command(version)]
#[command(about = "PR Receipts: a local flight recorder for AI-written code")]
pub struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Create a starter policy and ignore local receipt bundles.
    Init(InitArgs),
    /// Run an agent, shell, package manager, or test command and emit a receipt.
    Run(RunArgs),
    /// Render and verify a receipt.
    Receipt(ReceiptArgs),
    /// Check local Warden readiness and effective policy.
    Doctor(DoctorArgs),
    /// Show recent receipts.
    History(HistoryArgs),
    /// Render or post a GitHub PR comment for a receipt.
    GithubComment(GithubCommentArgs),
}

#[derive(Debug, Parser)]
struct InitArgs {
    /// Policy file to create.
    #[arg(long, default_value = "warden-policy.json")]
    path: PathBuf,

    /// Overwrite an existing policy file.
    #[arg(long)]
    force: bool,

    /// Do not add `.warden/` to `.gitignore`.
    #[arg(long)]
    no_gitignore: bool,
}

#[derive(Debug, Parser)]
struct RunArgs {
    /// Directory where Warden stores receipts.
    #[arg(long, default_value = ".warden")]
    receipt_dir: PathBuf,

    /// JSON policy file that overlays the default policy.
    #[arg(long)]
    policy: Option<PathBuf>,

    /// Agent label to show on the receipt.
    #[arg(long)]
    agent: Option<String>,

    /// Override sandbox policy for this run.
    #[arg(long, value_enum)]
    sandbox: Option<SandboxMode>,

    /// Override network policy for this run.
    #[arg(long, value_enum)]
    network: Option<NetworkMode>,

    /// Command to run. Use `--` before the command.
    #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
    command: Vec<String>,
}

#[derive(Debug, Parser)]
struct ReceiptArgs {
    /// Receipt path to render.
    #[arg(long, default_value = ".warden/last-receipt.json")]
    path: PathBuf,

    /// Output format.
    #[arg(long, value_enum, default_value_t = ReceiptFormat::Text)]
    format: ReceiptFormat,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum ReceiptFormat {
    Text,
    Markdown,
    Json,
}

#[derive(Debug, Parser)]
struct DoctorArgs {
    /// JSON policy file that overlays the default policy.
    #[arg(long)]
    policy: Option<PathBuf>,

    /// Override sandbox policy for this check.
    #[arg(long, value_enum)]
    sandbox: Option<SandboxMode>,

    /// Override network policy for this check.
    #[arg(long, value_enum)]
    network: Option<NetworkMode>,
}

#[derive(Debug, Parser)]
struct HistoryArgs {
    /// Directory where Warden stores receipts.
    #[arg(long, default_value = ".warden")]
    receipt_dir: PathBuf,

    /// Maximum receipts to show.
    #[arg(long, default_value_t = 10)]
    limit: usize,

    /// Output format.
    #[arg(long, value_enum, default_value_t = HistoryFormat::Text)]
    format: HistoryFormat,
}

#[derive(Debug, Parser)]
struct GithubCommentArgs {
    /// Receipt path to render or post.
    #[arg(long, default_value = ".warden/last-receipt.json")]
    path: PathBuf,

    /// Pull request number. If omitted, Warden asks `gh pr view`.
    #[arg(long)]
    pr: Option<String>,

    /// Print the comment body instead of posting it.
    #[arg(long)]
    dry_run: bool,
}

pub fn main_entry() -> Result<i32> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Init(args) => {
            init_project(InitOptions {
                path: args.path,
                force: args.force,
                gitignore: !args.no_gitignore,
            })?;
            Ok(0)
        }
        Commands::Run(args) => execute(RunOptions {
            receipt_dir: args.receipt_dir,
            policy_path: args.policy,
            agent: args.agent,
            sandbox: args.sandbox,
            network: args.network,
            command: strip_separator(args.command),
        }),
        Commands::Receipt(args) => {
            let receipt = ReceiptEnvelope::load(&args.path)?;
            match args.format {
                ReceiptFormat::Text => print!("{}", receipt.format_text()),
                ReceiptFormat::Markdown => print!("{}", receipt.format_markdown()),
                ReceiptFormat::Json => {
                    println!("{}", serde_json::to_string_pretty(&receipt)?);
                }
            }
            Ok(if receipt.verify() { 0 } else { 2 })
        }
        Commands::Doctor(args) => doctor(DoctorOptions {
            policy_path: args.policy,
            sandbox: args.sandbox,
            network: args.network,
        }),
        Commands::History(args) => {
            history(HistoryOptions {
                receipt_dir: args.receipt_dir,
                limit: args.limit,
                format: args.format,
            })?;
            Ok(0)
        }
        Commands::GithubComment(args) => {
            github_comment(GithubCommentOptions {
                receipt_path: args.path,
                pr: args.pr,
                dry_run: args.dry_run,
            })?;
            Ok(0)
        }
    }
}

fn strip_separator(mut command: Vec<String>) -> Vec<String> {
    if command.first().map(|value| value == "--").unwrap_or(false) {
        command.remove(0);
    }
    command
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_double_dash_separator() {
        assert_eq!(
            strip_separator(vec!["--".to_string(), "echo".to_string()]),
            vec!["echo".to_string()]
        );
    }
}
