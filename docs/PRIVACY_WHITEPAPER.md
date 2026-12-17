# PESU Pulse privacy whitepaper

**Version:** 1.0 (17 December 2026)  
**Applies to:** privacy-core v0.1.2 and the hosted production service

## 1. Why PESU Pulse needs PESU Academy credentials

PESU Pulse mirrors a student's PESU Academy attendance, timetable, marks,
results, assignments, seating and course materials into a calmer dashboard with
alerts and study tools. PESU Academy's student portal is session-based and does
not provide a delegated OAuth-style login for this use. To sync on the student's
behalf, PESU Pulse must be able to sign in with the student's PESU login ID and
password.

That creates a real trust question: **can the operators read university
credentials, and what controls apply?** This document describes the controls,
what they prove, and where trust is still required.

## 2. Credential handling

### 2.1 At rest

Production stores three PESU credential values per linked account:

1. login ID / SRN (`pesu.srn`),
2. PESU password (`pesu.password`),
3. PESU session bearer token (`pesu.token`).

All three are encrypted with an authenticated cipher (Fernet: AES-128-CBC with
HMAC-SHA256) through `pesu_pulse_privacy_core.vault.SecretVault`. Each
ciphertext:

- names the key id used to encrypt it (`ppc1:<key_id>:<token>`);
- wraps an envelope containing the plaintext and a **purpose** identifier;
- fails closed if the purpose does not match the field being decrypted, if the
  ciphertext was modified, or if the key id is unknown.

Purpose binding prevents swapping ciphertexts between fields under the same
keyring (for example, copying an encrypted PESU token into the password column
will not decrypt as a password).

The same vault protects TOTP secrets (`user.totp`) and students' optional
AI-provider keys (`ai.byok`). Application account passwords are not stored
reversibly; they are hashed with scrypt and a random salt.

### 2.2 Key separation and rotation

The encryption keyring is configured separately from `SECRET_KEY`:

- `CREDENTIAL_ENCRYPTION_KEYS=key_id:fernet_key,...`
- `CREDENTIAL_ENCRYPTION_ACTIVE_KEY_ID=key_id`
- `SECRET_KEY` signs app sessions and the audit HMAC chain only.

Consequences:

- Rotating the credential keyring does not log users out.
- Rotating `SECRET_KEY` logs users out and breaks the audit chain if not
  re-signed, but does not make stored credentials unreadable.
- A new key can be added beside the old one, made active, and applied by
  restarting; startup re-wraps stored ciphertexts under the active key and is
  idempotent. Old keys stay readable until removed after rotation.

Current limitation: the keyring is stored in a mode-`0600` environment file on
the application hosts, not in a KMS/HSM. Both production workers share the same
keyring because they share the database.

### 2.3 In memory and in use

The backend decrypts PESU credentials only when it needs to authenticate to
PESU Academy: linking/re-linking, scheduled or manual sync, attendance watch,
materials retrieval and exam-timetable refresh. Ordinary API requests do not
need credential plaintext. Credentials are never returned by admin or user API
payloads and are not written to audit details.

There is **no claim of end-to-end encryption or zero knowledge** here. At the
point of sign-in, the backend process holds the PESU password in memory and
sends it to PESU Academy. An operator with root access to a production host and
the keyring can, in principle, access plaintext. The goal is to make that access
narrowly scoped, auditable at the application layer, impossible through normal
admin UI, and removable when a student unlinks or an account is deleted.

### 2.4 Why zero-knowledge is not possible with the current API, technology and trade-offs

Think of PESU Pulse as a custom, upgraded client for PESU Academy, in the same
broad category as alternative or modded clients people use for extra features —
for example WhatsApp Plus/GB WhatsApp, YouTube Vanced, or third-party Telegram,
Facebook and Instagram clients. It is a different app using your own university
account to reach the same PESU service, with extra study and dashboard tools on
top. Those names are only comparisons: PESU Pulse is not affiliated with PESU,
PESU Academy or any of those services, does not modify PESU’s app, and is not a
replacement for official PESU systems.

Strictly, zero-knowledge is a cryptography term. In everyday privacy language it
would mean the backend could sync attendance, marks, timetable and alerts without
ever being able to read the PESU password or session token, even during a sync.
PESU Pulse cannot promise that with today’s PESU API and its hosted background
sync design:

- **No delegated PESU login:** PESU Academy does not provide an OAuth-style
  permission flow or a supported third-party sync API. A client that fetches
  student data has to submit the SRN and password and use the resulting portal
  session.
- **Background sync needs a server login:** attendance alerts, syncing while the
  app is closed and daily briefs require a backend process to sign in on the
  student’s behalf. At that moment the server must hold usable credentials.
  Encrypting them at rest protects storage; it cannot make the server unable to
  read them during sync.
- **A device-only design changes the trade-offs:** keeping credentials only in a
  browser extension, mobile agent or local helper could move the PESU login onto
  the device, but would mean separate maintained clients for every browser and
  OS, direct portal session handling on the device, an always-on device for
  background sync, and moving plaintext-dependent features such as search,
  notifications, AI Tutor and flashcards to the client. That is a different
  maintenance, reliability and feature trade-off, not a drop-in replacement for
  the hosted background-sync design.
- **Hardware and key-custodian alternatives change the trust model:** enclaves,
  HSMs or an external key custodian with remote attestation could reduce
  operator access, but add infrastructure cost and operational complexity, still
  are not mathematical zero-knowledge, and change who must be trusted. They are
  a different architecture choice, not a drop-in setting.

Because the backend needs PESU credentials to act as the student’s client, PESU
Pulse encrypts them at rest with a dedicated, versioned, purpose-bound keyring
separate from the session-signing secret, decrypts them only in memory for link
and sync operations, never sends them to AI, email, push, GIF or export data, and
provides unlink and account-deletion controls. If PESU introduces an official
delegated access API, the architecture can move closer to zero-knowledge.

## 3. Logging, redaction and export safety

`pesu_pulse_privacy_core.redaction` provides:

- exact-value redaction for secrets known to the running process (API keys,
  signing secret, keyring values, provider tokens, etc.);
- pattern redaction for `Authorization: Bearer ...`, `password=...`, JSON
  secret fields, cookies, database URLs with passwords and PEM private keys;
- a logging filter covering messages, format args, tracebacks and stack info;
- recursive payload redaction/safe-export helpers that also strip `*_enc`
  columns.

Production installs the filter on the app, root and Uvicorn loggers. Redaction
is defence in depth, not permission to log secrets: code paths are written not
to log credentials, and production access to logs remains restricted.

## 4. Data minimisation and egress

The package's `policy.py` declares which data classes may go to which
destinations; tests pin these rules. In particular:

- PESU credentials → PESU Academy only (no AI, email, push, GIF or export).
- Academic cache → database and the student's own device.
- AI features → explicit question, selected PDF/deck excerpts or flashcard
  drafts; no credentials, attendance, chat, profile, TOTP or email.
- Email/push → only the content needed for that delivery.
- GIF search → search term only; media loads from the provider CDN.

The complete category-by-category breakdown, including infrastructure providers
that carry requests in transit, is in [DATA_MAP.md](DATA_MAP.md).

PESU Pulse does not sell student data and the frontend contains no third-party
advertising or analytics/tracker SDKs.

## 5. Lifecycle

- **Unlink:** deleting a PESU link removes the PESU account row (encrypted
  SRN/password/token) and clears cached academic tables. Other PESU Pulse data
  remains until separately deleted.
- **Account deletion:** available in **Settings → Data & account → Delete
  account**, re-authenticated with the current password and, when 2FA is
  enabled, an authenticator or recovery code. Deletion revokes all sessions,
  frees the invite slot, records an admin audit entry, deletes the account,
  PESU link/credentials, academic cache, chats, decks, uploads/media and other
  user-linked rows, and clears stored upload/media files. Owned E-Clubs must be
  deleted or transferred first. Administrators can also delete accounts.
- **Account export:** **Settings → Data & account → Download export** produces a
  rate-limited, uncached JSON copy of the account profile, linked PESU profile,
  cached academic data, authored content, owned E-Clubs, decks/cards/study
  history, settings and devices. Passwords, PESU credentials/tokens, MFA
  secrets, recovery/verification/reset hashes, BYOK keys, push endpoints/tokens,
  session identifiers and internal paths are omitted.
- **Retention:** chat messages older than 90 days are purged; sync diagnostics
  are kept 14 days; orphaned shared material text is purged after 30 days; AI
  cache entries are not reused after 14 days. The append-only admin audit log is
  not automatically purged.
- **Backups:** automated daily `pg_dump` files stay on the database host under a
  restricted directory, mode `0600`, for 14 days. They are not automatically
  copied off-host or separately encrypted by PESU Pulse. Deleted data can
  remain in backups until expiry.

## 6. Access model

- **Students:** see their own data; peer visibility follows privacy settings.
- **Moderators/admins:** use role-checked staff endpoints for approvals,
  moderation and operations. The staff API does not expose PESU passwords,
  PESU tokens, TOTP secrets or BYOK keys. Admin actions and PESU link changes
  are recorded in the hash-chained admin audit log.
- **Operator:** currently a single maintainer with SSH/root and database
  access. The operator can access hosts, logs and backups and can decrypt
  stored credentials with the keyring. The admin audit log is tamper-evident
  against database-only edits but not against someone with host access and
  `SECRET_KEY`.

## 7. What open source here proves — and what it does not

**It lets anyone verify:**

- how secrets are encrypted at rest, how purposes/key ids/rotation work, and
  that session signing uses a separate secret;
- how log/export redaction behaves and what its tests enforce;
- which data-class egress rules are asserted;
- the data map and stated limitations against the privacy-core code.

**It does not prove:**

- that the private PESU integration, API routes and deployment configuration
  contain no defects or unwanted behavior (they remain private to reduce
  reconnaissance/cloning risk);
- that the deployed server binary exactly matches a public commit — there is no
  reproducible-build/remote-attestation chain; only the package version can be
  compared with the live trust page;
- that no human operator can access data — the hosted server and keyring remain
  a trust boundary;
- that third-party providers handle data exactly as PESU Pulse expects.

These limitations are why the project also publishes a data map, a security
contact and this whitepaper.

## 8. Threat model summary

| Threat | Mitigation | Remaining risk |
| --- | --- | --- |
| Database dump/backup leaks PESU passwords/tokens | Purpose-bound authenticated encryption of SRN, password, token, TOTP and BYOK keys; separate keyring | Operator with host + keyring access can decrypt; backups are not separately encrypted from host |
| Session signing secret leaks | Separate from credential keyring; rotating it does not expose credentials | Session revocation/admin audit forging still possible if `SECRET_KEY` leaks |
| Ciphertext swapped between fields | Purpose binding in vault envelope | None known beyond implementation bugs |
| Credentials leak in logs/errors/exports | Redaction filter + safe-export helper + code discipline | Redaction is pattern/known-secret based; novel secret formats could slip through if code logs them |
| Credentials sent to AI/email/push/GIF | Application-level separation + declared egress policy/tests | Third-party edge proxies (Cloudflare/Vercel) necessarily carry API traffic in transit |
| Unauthorized student data access | Session auth, role checks, ownership checks, rate limits, admin audit log | Private backend code is outside this package; operator access remains trusted |
| Product copying | Integration/API/product code kept private | Not a security boundary; similar logic can still be implemented elsewhere |
