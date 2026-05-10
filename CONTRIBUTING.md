# Contributing

Thanks for helping improve PR Receipts.

## Local setup

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --locked --all-targets --all-features
```

Use `cargo run -- <command>` while iterating locally. For example:

```bash
cargo run -- doctor --sandbox off
```

## Pull requests

- Keep changes focused on one behavior or documentation improvement.
- Add or update tests when behavior changes.
- Update `README.md` when commands, receipt fields, or platform support changes.
- Do not commit generated `.warden/` receipt bundles.
- Do not include secrets, tokens, private keys, local `.env` files, or personal account data in examples or tests.

## Issues

Useful issues include the Warden version, operating system, command run, expected behavior, actual behavior, and any receipt output that does not contain sensitive data.
