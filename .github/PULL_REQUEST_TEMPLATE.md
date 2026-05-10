## Summary

-

## Verification

- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --all-targets --all-features -- -D warnings`
- [ ] `cargo test --locked --all-targets --all-features`

## Safety

- [ ] No secrets, private keys, local `.env` values, or generated `.warden/` receipts are included.
