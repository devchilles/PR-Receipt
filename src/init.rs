use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

use crate::policy::Policy;

pub struct InitOptions {
    pub path: PathBuf,
    pub force: bool,
    pub gitignore: bool,
}

pub fn init_project(options: InitOptions) -> Result<()> {
    if options.path.exists() && !options.force {
        anyhow::bail!(
            "{} already exists; pass --force to overwrite it",
            options.path.display()
        );
    }

    if let Some(parent) = options
        .path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }

    let policy = serde_json::to_string_pretty(&Policy::default())?;
    fs::write(&options.path, format!("{policy}\n"))
        .with_context(|| format!("failed to write {}", options.path.display()))?;
    println!("Created {}", options.path.display());

    if options.gitignore {
        ensure_gitignore_entry(Path::new(".gitignore"), ".warden/")?;
    }

    Ok(())
}

fn ensure_gitignore_entry(path: &Path, entry: &str) -> Result<()> {
    let existing = fs::read_to_string(path).unwrap_or_default();
    if existing.lines().any(|line| line.trim() == entry) {
        println!("Already ignoring {entry}");
        return Ok(());
    }

    let mut next = existing;
    if !next.is_empty() && !next.ends_with('\n') {
        next.push('\n');
    }
    next.push_str(entry);
    next.push('\n');

    fs::write(path, next).with_context(|| format!("failed to update {}", path.display()))?;
    println!("Updated {} with {}", path.display(), entry);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gitignore_entry_is_idempotent() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join(".gitignore");

        ensure_gitignore_entry(&path, ".warden/").unwrap();
        ensure_gitignore_entry(&path, ".warden/").unwrap();

        let text = fs::read_to_string(path).unwrap();
        assert_eq!(text.matches(".warden/").count(), 1);
    }
}
