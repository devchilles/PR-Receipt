use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use anyhow::{Context, Result};
use walkdir::{DirEntry, WalkDir};

use crate::git::FileChange;
use crate::receipt::sha256_hex;

#[derive(Clone, Debug, Default)]
pub struct Snapshot {
    files: BTreeMap<String, String>,
}

impl Snapshot {
    pub fn capture(cwd: &Path) -> Result<Self> {
        let mut files = BTreeMap::new();
        for entry in WalkDir::new(cwd)
            .into_iter()
            .filter_entry(|entry| !is_ignored(entry))
        {
            let entry = entry?;
            if !entry.file_type().is_file() {
                continue;
            }
            let path = entry.path();
            let rel = path
                .strip_prefix(cwd)
                .unwrap_or(path)
                .to_string_lossy()
                .replace('\\', "/");
            let bytes =
                fs::read(path).with_context(|| format!("failed to read {}", path.display()))?;
            files.insert(rel, sha256_hex(&bytes));
        }
        Ok(Self { files })
    }

    pub fn diff(&self, after: &Self) -> Vec<FileChange> {
        let mut paths = BTreeSet::new();
        paths.extend(self.files.keys().cloned());
        paths.extend(after.files.keys().cloned());

        paths
            .into_iter()
            .filter_map(|path| {
                let before_hash = self.files.get(&path);
                let after_hash = after.files.get(&path);
                match (before_hash, after_hash) {
                    (None, Some(_)) => Some(FileChange {
                        path,
                        status: "A".to_string(),
                    }),
                    (Some(_), None) => Some(FileChange {
                        path,
                        status: "D".to_string(),
                    }),
                    (Some(before), Some(after)) if before != after => Some(FileChange {
                        path,
                        status: "M".to_string(),
                    }),
                    _ => None,
                }
            })
            .collect()
    }
}

fn is_ignored(entry: &DirEntry) -> bool {
    let name = entry.file_name().to_string_lossy();
    matches!(
        name.as_ref(),
        ".git" | ".warden" | "target" | "node_modules" | ".venv" | "venv" | "__pycache__"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_diff_detects_changes() {
        let temp = tempfile::tempdir().unwrap();
        fs::write(temp.path().join("a.txt"), "one").unwrap();
        let before = Snapshot::capture(temp.path()).unwrap();
        fs::write(temp.path().join("a.txt"), "two").unwrap();
        fs::write(temp.path().join("b.txt"), "new").unwrap();
        let after = Snapshot::capture(temp.path()).unwrap();
        let diff = before.diff(&after);
        assert_eq!(diff.len(), 2);
        assert!(diff.iter().any(|change| change.path == "a.txt"));
        assert!(diff.iter().any(|change| change.path == "b.txt"));
    }
}
