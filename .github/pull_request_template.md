## What and why

<!-- What changed, and the reason. Link the issue if there is one. -->

## Checklist

- [ ] `cargo fmt --all -- --check`, `cargo clippy --all-targets --locked -- -D warnings`, `cargo test --locked` pass
- [ ] New behaviour has a test in `tests/api.rs`
- [ ] API changes update `API.md` and `openapi.yaml` in this PR
- [ ] Schema changes are a new append-only migration in `migrations/`
- [ ] Panel changes are in `panel/index.html` and copied to `docs/index.html`
- [ ] No secrets (share links, tokens, node keys) in logs, audit details, or responses to lower-privilege roles
- [ ] No payment/sales functionality
