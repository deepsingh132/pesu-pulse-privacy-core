# PESU Pulse privacy core

This repository contains the small, privacy-critical Python package used by
[PESU Pulse](https://pesupulse.mandeep.app): a versioned credential vault, secret
redaction for logs/exports, retention helpers, safe-export helpers and a declared
egress policy.

It exists so students and security reviewers can read and test the code that
protects their most sensitive data. It is **not** the PESU Pulse backend.

## What this repository is — and is not

**Included (and imported by the production backend):**

- `pesu_pulse_privacy_core.vault` — authenticated encryption with a versioned
  keyring, key separation from the session-signing secret, purpose binding, and
  rotation support.
- `pesu_pulse_privacy_core.redaction` — best-effort redaction of known secrets
  and secret-shaped values in logs, tracebacks and export payloads.
- `pesu_pulse_privacy_core.lifecycle` — retention-cutoff and safe-export helpers.
- `pesu_pulse_privacy_core.policy` — declared egress rules and an assertion
  helper; tests pin the rule that PESU credentials may only go to PESU Academy.
- `docs/` — the data map, privacy whitepaper and FAQ that describe how the
  hosted service handles data.

**Deliberately not included:**

- PESU Academy integration clients, endpoints, selectors or sync logic.
- API routes, authentication/session plumbing, RBAC, admin/moderation code,
  rate limits or anti-abuse logic.
- Database schema, deployment configuration, infrastructure layout, feature
  flags or environment files.
- Product logic such as AI Tutor routing/prompts, flashcards, materials indexing,
  chat, notifications, E-Clubs, gamification or analytics.

Keeping those private reduces reconnaissance and cloning risk; it is not a
security boundary. The hosted service must be secure even if an attacker knows
its routes.

## Production usage

The PESU Pulse backend pins this package at an exact Git commit in
`backend/requirements.txt` and imports it:

- `pesu_pulse_privacy_core.vault.SecretVault` encrypts PESU SRN, password and
  PESU session token, TOTP secrets and AI BYOK keys at rest.
- `pesu_pulse_privacy_core.redaction` is installed on application/server log
  handlers.
- `pesu_pulse_privacy_core.lifecycle` supplies retention cutoffs and safe-export
  redaction for the self-service JSON account export.
- The public trust page at <https://pesupulse.mandeep.app/trust> reads the
  deployed version from the backend's narrow public privacy-status endpoint.

Production ciphertexts written by this package look like:

```text
ppc1:<key_id>:<fernet token>
```

The Fernet token encrypts a JSON envelope binding the plaintext to a purpose
(such as `pesu.password` or `pesu.token`) and an explicit key id.

## Development

```bash
python -m venv .venv
. .venv/bin/activate
pip install -e . pytest
pytest
```

Requires Python 3.11+ and `cryptography`.

## Release and traceability

- Releases use annotated Git tags (`v0.1.0`, ...) and immutable commit archives.
- Production depends on the immutable commit archive, not a moving branch.
- The live trust page displays the package version reported by the deployed
  backend. This is traceability, not a cryptographic proof of the deployed
  build.

## Security

Please report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## License

Apache License 2.0. See [LICENSE](LICENSE).
