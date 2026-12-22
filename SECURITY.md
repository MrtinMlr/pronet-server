# Security Policy

## Reporting a vulnerability

Please report security issues privately, not as a public issue: use
GitHub's private vulnerability reporting for this repository
(Security tab → "Report a vulnerability") if available, or contact the
maintainer through the ProNet project channels. Include what you found,
how to reproduce it, and the impact you believe it has. Please give a
reasonable window to fix before public disclosure.

## Scope notes for researchers

- The backend must run behind a TLS reverse proxy; the binary itself
  serves plain HTTP. Findings that assume tokens crossing the network
  unencrypted in a correct deployment are out of scope — but a way to
  make the server itself leak secrets (share links, node keys, tokens)
  to a less-privileged role or an unauthenticated caller is very much in
  scope.
- Admin roles: `admin` sees config share links, node keys and the audit
  log; `support` and `viewer` must never receive them. Any path around
  that is a vulnerability.
- Device tokens, node keys and session tokens are 256-bit random values
  stored as SHA-256 hashes by design (see
  `docs/adr/0002-token-hashing.md`); admin passwords use Argon2id.
- Demo-mode panel data is labelled sample data, not real user data.
