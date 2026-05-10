# Public Release Checklist

Use this before changing the GitHub repository from private to public.

## Privacy

- Confirm commit authors use the anonymous publishing identity.
- Confirm `git log --format=fuller --all` does not expose a personal email address.
- Confirm current files and Git history do not contain credentials, private keys, local `.env` files, personal paths, or private account names.
- Keep the repository private until the launch image and X copy are ready.

## Repository health

- `cargo fmt --all -- --check`
- `cargo clippy --all-targets --all-features -- -D warnings`
- `cargo test --locked --all-targets --all-features`
- `cargo package --locked --list`

## GitHub settings

- Keep issues enabled.
- Keep wiki disabled unless long-form docs need it.
- Enable Dependabot alerts and security updates when available.
- Enable private vulnerability reporting when available.
- Add repository topics that match the project: `rust`, `cli`, `ai-agents`, `code-review`, `provenance`, `developer-tools`.
- Create a `v1.0.0` tag and GitHub release after the final commit is pushed.

## Launch

- Make the repository public.
- Re-check the public community profile.
- Post the launch image and copy from the anonymous dev account.
- Pin a short issue for roadmap ideas if you want public feedback.
