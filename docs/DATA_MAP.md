# PESU Pulse data map

**Scope:** the hosted production service at `pesupulse.mandeep.app` /
`pesupulse.vercel.app`, as implemented on **17 December 2026** (privacy-core
v0.1.0). Staging is separate, uses synthetic/test data, and is not described as
production.

This map describes what the service does. Where a control has a limitation, the
limitation is stated here rather than hidden.

## 1. PESU Academy data

PESU Pulse is an unofficial client. It signs in to PESU Academy on the student's
behalf to fetch academic data.

| Category | What is stored | Where | Application-level encryption | Retention / deletion |
| --- | --- | --- | --- | --- |
| PESU login ID (SRN) | `pesu_accounts.srn_enc`; also plaintext `srn` profile field after a successful link | Postgres | `srn_enc` encrypted with credential keyring, purpose `pesu.srn`; `srn` plaintext for display | Removed on unlink, relink to a different SRN, or account deletion |
| PESU password | `pesu_accounts.password_enc` | Postgres | Encrypted with credential keyring, purpose `pesu.password` | Removed on unlink or account deletion; overwritten on re-link |
| PESU session token | `pesu_accounts.token_enc` | Postgres | Encrypted with credential keyring, purpose `pesu.token` | Replaced on re-link; removed with account row. Tokens are short-lived upstream. |
| PESU profile | PESU user id, name, SRN, class/branch/program/section, photo URL | Postgres | No application-level encryption | Removed on unlink or account deletion; refreshed on sync |
| Academic cache | Semesters, attendance totals and lecture records, attendance snapshots, timetable, calendar events, ISA marks, ESA/semester results, exam seating, assignments and submission status, exam schedule | Postgres | No application-level encryption | Cleared on unlink, SRN change, or account deletion; refreshed by sync |
| Course material index | Metadata and extracted/OCR text of PDFs opened through PESU Pulse, keyed by a SHA-256 content hash and shared across students who open the same file. PDF bytes themselves are not stored. | Postgres full-text index | No application-level encryption | Shared text is reused for 14 days; orphaned rows are purged after 30 days without access; removed with account rows where applicable |
| User study artifacts derived from materials | Bookmarks, PDF annotations, flashcard decks/cards, review history, imported Anki/CSV decks, private flashcard media, generated ISA paper metadata | Postgres and shared storage for uploaded media | No application-level encryption | Kept until deleted by the student, deck deletion, or account deletion |

### Where PESU credentials go

- **PESU Academy** (`www.pesuacademy.com`): receives the login ID/password to
  authenticate and receives requests for the student's data.
- **Nowhere else as an application-level destination.** Credentials are not
  included in AI Tutor prompts, flashcard AI review, email, push notifications,
  GIF search or exports.
- **In transit**, requests to the PESU Pulse API are delivered through the
  hosting/edge providers described in §4 (Cloudflare and, on the Vercel
  hostname/preview path, Vercel). Those providers necessarily process request
  bytes to deliver the site and API. PESU Pulse does not add credentials to
  analytics, email, push or AI payloads.
- Credentials are decrypted **in backend process memory** when a student links
  or re-links an account and when a sync, attendance watch, materials fetch or
  exam-timetable refresh logs in to PESU Academy. They are not decrypted for
  ordinary dashboard, chat, study or admin requests.

## 2. PESU Pulse account and security data

| Category | What is stored | Where | Protection | Retention / deletion |
| --- | --- | --- | --- | --- |
| Account profile | Email, display name, account status/approval/suspension fields, optional status reason, timestamps | Postgres | No application-level encryption | Deleted with account |
| App password | scrypt hash with per-password salt | Postgres | One-way hash | Replaced on password change; deleted with account |
| MFA | TOTP secret (`totp_secret_enc`), recovery-code SHA-256 hashes, short-lived MFA challenge | Postgres | TOTP secret encrypted with credential keyring, purpose `user.totp`; recovery codes hashed | TOTP secret removed when 2FA is disabled or account deleted |
| Sessions | Random session id, creation/expiry/last-seen timestamps, user agent, IP address, MFA timestamp, revocation time; signed first-party `HttpOnly` cookie | Postgres | Server-side revocable JWT signed with `SECRET_KEY` | Idle 14 days / absolute 30 days by default; expired/revoked rows pruned periodically; removed on account deletion |
| Email/reset tokens | SHA-256 hashes of single-use tokens, IP, timestamps | Postgres | Hashed | Expire or consumed; removed with account rows where applicable |
| Roles and invitations | Staff roles, invite-code usage, approval metadata | Postgres | No application-level encryption | Kept while account/invite exists; deleting an account frees its invite slot |
| Admin audit log | Actor/target emails, action, detail JSON, timestamps, hash chain. PESU link entries include SRN; relink entries may include previous SRN and whether cache was cleared. No passwords/tokens. | Postgres | HMAC-SHA256 chain keyed by `SECRET_KEY` | **Append-only and not automatically purged**, including after a user is deleted, so moderation evidence is preserved |

### Encryption and key custody (production)

- **Credential keyring:** `CREDENTIAL_ENCRYPTION_KEYS` with
  `CREDENTIAL_ENCRYPTION_ACTIVE_KEY_ID` (active id `2026-12` on 17 Dec 2026).
  It uses Fernet (AES-128-CBC + HMAC-SHA256) and is separate from `SECRET_KEY`.
  Ciphertexts are purpose-bound (`ppc1:<key_id>:<fernet token>`).
- **Session secret:** `SECRET_KEY` signs session JWTs and the audit HMAC chain.
  It does not encrypt stored credentials. Changing it invalidates sessions;
  rotating the credential keyring does not.
- **Key location:** secrets live in a mode-`0600` environment file readable by
  the service account on the production application hosts and are distributed
  to both workers that share the database. There is no external KMS/HSM in use
  currently. Key rotation is supported by adding a new key id, switching the
  active id and restarting; the active key re-wraps stored values.
- **What is not application-level encrypted:** academic cache, chat, study
  content, profile and account metadata are stored in Postgres without
  PESU Pulse field-level encryption. They rely on database/OS/cloud access
  controls. Disk-level encryption depends on the cloud/OS configuration.
- **Logs:** PESU Pulse installs a redaction filter that replaces configured
  secret values and common secret shapes (`Bearer ...`, `password=...`,
  API-key/JSON fields, DB URLs, PEM private keys) in log messages, args and
  tracebacks. Production logs and host access remain restricted to the operator.

## 3. Student-created content and study data

| Category | Examples | Visibility | Retention |
| --- | --- | --- | --- |
| Settings/privacy | Target attendance, notification preferences, chat/photo visibility, wallpaper, onboarding, profile bio, leaderboard opt-in | Own account; some settings determine what peers see | Until changed/deleted with account |
| Section and E-Club content | Notices, polls/votes, posts, doubts/answers/votes, E-Club membership/messages, pinned messages | Approved students in the relevant section/club; staff can moderate | Until deleted by author/moderator or account deletion; chat purge applies to chat messages |
| Direct and group chat | Threads/messages, replies, reads/deliveries, blocks, reports, GIF links, wallpapers | Participants; staff can review reports/moderation | Chat messages older than 90 days are purged every 6 hours; other rows follow account/content deletion |
| Shared inbox | Links, pasted text, uploaded PDFs | Owner only | Until deleted by owner or account deletion; uploaded files are stored on shared storage and removed when the item is deleted through the app |
| Flashcards/study | Decks, cards, review events, daily activity, streaks, achievements, opt-in leaderboards, rewards/cosmetics, duels, study-buddy attempts, annotations, imported ISA papers | Mostly private; leaderboard/profile items only as opted in; duel opponents see match data | Until deleted by student or account deletion; stale leaderboard snapshots have a 60-day retention setting |
| AI Tutor and AI review | Chat threads/messages, questions/answers/citations, usage counters, cache entries, provider/model names, optional BYOK key | Private to the student. BYOK key (`key_enc`) encrypted with credential keyring, purpose `ai.byok`, shown only as last 4 characters | Chat/cache kept until deleted or account deletion; cache entries older than 14 days are not reused; AI usage counters per day |
| Devices and notifications | Browser push endpoint + keys + user agent; Android FCM token/device/version; push/alert logs, dismissal markers | Private to the account | Device rows until removed/unregistered/account deletion; alert/push logs until deleted with account; stale dismissals pruned |
| Invitations/profile extras | Personal invite code, optional public profile fields/cosmetics | Invite code shared by the student; public profile visible to approved students per settings | Until changed/deleted with account |
| Shared storage | Uploaded flashcard media, shared-inbox files, NFS-backed media | Private per owner/account | Removed on item/deck deletion; account deletion cascades DB rows — operator follow-up may be needed for orphaned blobs |

## 4. What leaves the server, and to whom

| Recipient | Data received | Purpose |
| --- | --- | --- |
| **PESU Academy** (`pesuacademy.com`) | Student login ID/password, PESU session token, requests for academic/portal pages and materials | Link/validate account, sync attendance/timetable/assignments/marks/results/seating/materials/exams |
| **Cloudflare** | TLS/DNS, API edge Worker, Tunnel traffic for `/api/*`; request/response bytes in transit, visitor IP and request metadata, API payloads (including credentials when sent to the API) | Edge routing, TLS, tunnel, abuse protection. No application-level data sharing beyond carrying requests |
| **Vercel** | Static frontend hosting and routing. On `pesupulse.vercel.app` and preview paths, `/api/*` rewrites proxy API requests through Vercel (including request bodies) | Frontend hosting/proxy |
| **Microsoft Azure** | Postgres database, Redis coordination, NFS shared storage, app worker with scheduler, daily database backups | Core hosting/database/storage |
| **Oracle Cloud Infrastructure (OCI)** | App worker, reverse proxy, Cloudflare Tunnel connector | Core hosting |
| **Resend** | Recipient email address, subject, plain-text/HTML email body: verification, password reset, approval/welcome, daily brief, absence/alert emails, test emails. Daily briefs contain attendance/subject info and today's classes. No PESU password/token. | Transactional email delivery (currently configured provider: Resend) |
| **Browser push services / Firebase Cloud Messaging** | Push endpoint/FCM token, notification title/body needed for the alert. Chat push previews may include sender name and up to 160 characters of the message; section pushes contain notice title/body. | Web Push (VAPID) and Android push delivery |
| **AI providers (Google Gemini, Groq, OpenRouter)** | For opted-in AI Tutor: the student's question, selected PDF-page/deck excerpts (up to eight 1,200-character chunks), fixed system instructions. For optional flashcard AI review: flashcard fronts/backs and selected source text. BYOK keys are sent only to their chosen provider as auth. Never PESU credentials, attendance, chat, profile, email or TOTP. | Answer generation / flashcard quality review; routing tries configured providers |
| **Giphy** | Chat GIF search term and provider API key (server-side); browser then loads GIF bytes from Giphy's CDN | GIF search |
| **PESU Pulse operator** | Infrastructure/root/database access on production hosts; can technically access encrypted values and server memory, logs and backups | Operations, incident response, support |

There are **no third-party advertising or analytics/tracker SDKs** in the web
frontend. PESU Pulse does not sell student data. External AI providers' own
handling of requests they receive is governed by their terms and settings.

## 5. Backups, deletion and operator access

- **Backups:** a daily `pg_dump` runs on the Azure database VM, writes into a
  restricted backup directory (mode `0700`, dump files mode `0600`, owned by
  the database service account), and automatically deletes its dated dump files
  older than 14 days. Backups are **on the same host, not copied off-host by an
  automated job, and not separately encrypted by PESU Pulse**; they depend on
  host/disk access controls. Manual pre-release snapshots may exist and are
  removed by the operator. Deleted data can remain in backups until they age
  out.
- **PESU unlink:** removes the PESU link, deletes the stored encrypted
  SRN/password/token and clears cached academic tables (attendance, timetable,
  calendar, marks/results, seating, exam schedule, alerts). Other PESU Pulse
  data (account, chats, decks) stays until separately deleted.
- **Account deletion:** available in **Settings → Data & account → Delete
  account**. It requires the current app password and, when two-factor
  authentication is enabled, an authenticator or recovery code. It revokes all
  sessions, frees the invite-code slot, records an admin audit entry, deletes
  the account and its PESU credentials, academic cache, chats, decks, private
  uploads/media and other user-linked rows, and clears stored upload/media
  files. Account owners must delete or transfer owned E-Clubs before deleting
  their account. Administrators can still delete accounts from the staff
  console. Admin audit entries and some shared course-index rows can outlive
  the account, and database backups may retain deleted data until they expire.
- **Account export:** available in **Settings → Data & account → Download
  export**. It returns one JSON file containing the account profile, linked PESU
  profile, cached academic data, authored chat/section/club content, owned
  E-Clubs, decks/cards and study history, settings and devices. Password hashes,
  PESU credentials/tokens, TOTP secrets, recovery/verification/reset hashes,
  BYOK keys, push endpoints/tokens, session identifiers and internal storage
  paths are omitted. Exports are rate-limited and served with `no-store`.
- **Operator access:** the project currently has a single operator/maintainer
  with SSH/root and database access to production. Application admins and
  moderators act through role-checked staff endpoints; those endpoints do not
  return PESU passwords, PESU tokens, TOTP secrets or BYOK keys. Because the
  operator controls the hosts and encryption keyring, “the app has no admin
  view” must not be read as “no human could ever access the data.” Open privacy
  code reduces the need to trust in undocumented behaviour; it does not remove
  the need to trust the operator and deployed build.

## 6. Retention quick reference

| Data | Default retention |
| --- | --- |
| Session | 14 days idle, 30 days absolute (admin sessions shorter: 12 h idle / 72 h absolute) |
| Chat messages | 90 days, purged every 6 hours |
| Sync diagnostic runs | 14 days |
| Orphaned shared material text | 30 days without access |
| AI answer cache reuse | 14 days |
| Leaderboard snapshots (if enabled) | 60 days |
| Automated Postgres dumps | 14 days, local to database host |
| Admin audit log | No automatic purge |
| Account, PESU link, decks, uploads, devices | Until deleted/unlinked by user/admin (or account deletion) |
| Account export JSON | Generated on demand; not stored by PESU Pulse |
