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

## What kind of app is PESU Pulse? Why not zero-knowledge?

PESU Pulse is an unofficial, upgraded client for PESU Academy. It is in the same
broad category as alternative or modded clients people use for extra features —
for example WhatsApp Plus/GB WhatsApp, YouTube Vanced, or third-party Telegram,
Facebook and Instagram clients. It uses your own PESU Academy account to reach
the same underlying service, and adds attendance maths, alerts, daily briefs,
materials, flashcards, AI study help, chat and E-Clubs on top.

Those names are familiar comparisons only. PESU Pulse is not affiliated with
PESU, PESU Academy or any of those apps and services, does not modify PESU's
app, and is not a replacement for official PESU systems. PESU Academy remains
the source of truth for attendance, marks, results, registration, fees and
notices, and PESU Pulse can break if PESU changes its portal.

### What zero-knowledge would mean here

Strictly, zero-knowledge is a cryptography term. In privacy discussions,
students usually mean: the backend could sync attendance, marks, timetable and
alerts without ever being able to read the PESU password or session token — even
during a sync. That is what PESU Pulse cannot promise today.

### Why zero-knowledge is not possible with the current API, technology and trade-offs

- **No delegated PESU login:** PESU Academy does not provide an OAuth-style
  “Sign in with PESU” permission flow or a supported third-party sync API. Any
  client that fetches your data has to submit your SRN and password and use the
  resulting portal session.
- **Background sync needs a server login:** attendance alerts, syncing while the
  app is closed and daily briefs require a backend process to sign in on your
  behalf. At that moment it must hold usable credentials. Encrypting them at
  rest protects storage; it cannot make the server unable to read them during
  sync.
- **A device-only design changes the trade-offs:** keeping credentials only in
  a browser extension, mobile agent or local helper could move the PESU login
  onto the device, but would mean separate maintained clients for every browser
  and OS, direct portal session handling on the device, an always-on device for
  background sync, and moving plaintext-dependent features such as search,
  notifications, AI Tutor and flashcards to the client. Those trade-offs
  produce different maintenance, reliability and feature costs; PESU Pulse
  chooses the hosted background-sync design instead.
- **Hardware and key-custodian alternatives change the trust model:** enclaves,
  HSMs or an external key custodian with remote attestation could reduce
  operator access, but add infrastructure cost and operational complexity, still
  are not mathematical zero-knowledge, and change who must be trusted. They are
  a different architecture choice, not a drop-in setting.

### What PESU Pulse does instead

Because the backend needs PESU credentials to act as your client, it encrypts
them at rest with a dedicated, versioned, purpose-bound keyring separate from
the session-signing secret; decrypts them only in memory for link and sync
operations; never sends them to AI, email, push, GIF or export data; provides
unlink and account-deletion controls; and documents the remaining trust
assumptions in the data map and whitepaper. If PESU introduces an official
delegated access API, the architecture can move closer to zero-knowledge.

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
