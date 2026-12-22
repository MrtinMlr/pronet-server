# ADR 0002: SHA-256 for random tokens, Argon2id for passwords

Status: accepted

## Context

An external audit suggested replacing SHA-256 with Argon2id/bcrypt for
device tokens, node keys and admin session tokens, on the grounds that
SHA-256 is "fast" and a leaked database would allow brute force. That
reasoning is correct for human passwords and wrong for these tokens;
this ADR records why, so the suggestion is not re-applied later.

## Decision

- **Admin passwords: Argon2id** (salted, slow). Passwords are
  low-entropy human secrets; a leaked hash must be expensive to crack.
- **Device tokens, node keys, admin session tokens: SHA-256.** These are
  256-bit values from the OS RNG (`random_hex(32)`), shown exactly once.
  There is no dictionary and no feasible brute force against a 256-bit
  space, fast hash or not; preimage resistance is what matters, and
  SHA-256 provides it.
- A slow salted hash would actively hurt here:
  - Salted hashes cannot be looked up by index, so every authenticated
    request would need to scan candidate rows and run an expensive
    verify against each — turning auth into a denial-of-service lever
    (unauthenticated callers could force Argon2 work at will).
  - SHA-256 keeps auth a single indexed lookup on `token_hash` /
    `key_hash`, which is also what makes rotation/revocation take
    effect immediately and atomically.
- Tokens are compared as hashes of the presented value; the plaintext
  is never stored, logged, or put in audit details/change payloads.

## Consequences

- A database leak exposes hashes of 256-bit random tokens (useless to
  an attacker) and Argon2id password hashes (expensive to crack), but
  not usable credentials. Config share links in the same database are
  the real secret to protect with file permissions and backups.
- If token entropy ever drops (short codes, user-chosen secrets), this
  decision must be revisited for that credential type.
