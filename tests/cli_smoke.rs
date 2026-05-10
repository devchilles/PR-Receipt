use std::fs;
use std::process::Command;

use assert_cmd::prelude::*;
use predicates::prelude::*;

#[test]
fn run_writes_receipt_and_receipt_renders() {
    let temp = tempfile::tempdir().unwrap();
    init_git_repo(temp.path());
    fs::write(temp.path().join("README.md"), "before\n").unwrap();
    Command::new("git")
        .args(["add", "README.md"])
        .current_dir(temp.path())
        .assert()
        .success();
    Command::new("git")
        .args(["commit", "-m", "initial"])
        .current_dir(temp.path())
        .assert()
        .success();

    Command::cargo_bin("warden")
        .unwrap()
        .args([
            "run",
            "--sandbox",
            "off",
            "--",
            "sh",
            "-c",
            "printf 'after\\n' > README.md",
        ])
        .current_dir(temp.path())
        .assert()
        .success();

    Command::cargo_bin("warden")
        .unwrap()
        .args(["receipt"])
        .current_dir(temp.path())
        .assert()
        .success()
        .stdout(predicate::str::contains("PR Receipt"))
        .stdout(predicate::str::contains("Tool: warden"))
        .stdout(predicate::str::contains("Files changed: 1"))
        .stdout(predicate::str::contains("Verification: sha256 OK"));

    Command::cargo_bin("warden")
        .unwrap()
        .args(["history", "--limit", "1"])
        .current_dir(temp.path())
        .assert()
        .success()
        .stdout(predicate::str::contains("PR Receipt History"))
        .stdout(predicate::str::contains("files=1"));
}

#[test]
fn init_writes_policy_and_gitignore() {
    let temp = tempfile::tempdir().unwrap();

    Command::cargo_bin("warden")
        .unwrap()
        .args(["init"])
        .current_dir(temp.path())
        .assert()
        .success()
        .stdout(predicate::str::contains("Created warden-policy.json"));

    let policy = fs::read_to_string(temp.path().join("warden-policy.json")).unwrap();
    assert!(policy.contains("\"sandbox\""));
    assert!(policy.contains("\"secret_paths\""));

    let gitignore = fs::read_to_string(temp.path().join(".gitignore")).unwrap();
    assert!(gitignore.lines().any(|line| line == ".warden/"));
}

#[test]
fn doctor_reports_effective_policy() {
    let temp = tempfile::tempdir().unwrap();

    Command::cargo_bin("warden")
        .unwrap()
        .args(["doctor", "--sandbox", "off"])
        .current_dir(temp.path())
        .assert()
        .success()
        .stdout(predicate::str::contains("Warden Doctor"))
        .stdout(predicate::str::contains("Policy: sandbox=off"));
}

fn init_git_repo(path: &std::path::Path) {
    Command::new("git")
        .args(["init"])
        .current_dir(path)
        .assert()
        .success();
    Command::new("git")
        .args(["config", "user.email", "warden@example.com"])
        .current_dir(path)
        .assert()
        .success();
    Command::new("git")
        .args(["config", "user.name", "Warden Test"])
        .current_dir(path)
        .assert()
        .success();
}
