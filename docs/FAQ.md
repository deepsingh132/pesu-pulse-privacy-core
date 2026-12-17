# Privacy FAQ

Answers reflect the production service as of **17 December 2026** (privacy-core
v0.1.2). See [DATA_MAP.md](DATA_MAP.md) for the full breakdown.

### Do you store my PESU Academy password?

Yes. PESU Pulse must sign in to PESU Academy on your behalf to sync attendance,
timetable, marks/materials and alerts. The password is stored encrypted with the
credential keyring, purpose-bound to the password field, and is only decrypted
in backend memory for linking and sync operations. It is never returned by an
API response, written to audit details or sent to email, push or AI providers.

### Can the developer read my PESU password?

The application has no admin screen or API that returns it. However, the
project currently has one operator with production host and database access,
and the encryption keyring is stored on those hosts. Technically, that operator
could decrypt stored credentials. Open-source privacy code and purpose binding
narrow and document how credentials are handled, but they do **not** make the
service zero-knowledge. Do not link a password you are unwilling to trust the
hosted operator with.

### Is my PESU session token encrypted too?

Yes. PESU session tokens are encrypted at rest alongside your SRN and password,
with the credential keyring using purpose `pesu.token`. They are never returned
by API responses or sent to email, push or AI providers.

### Is PESU Pulse zero-knowledge?

No. PESU Academy has no delegated OAuth-style login or third-party sync API, so
a backend that syncs in the background must sign in with your SRN and password
and needs usable credentials in memory during sync. Encrypting them at rest
protects stored data but is not zero-knowledge. Keeping credentials entirely
on-device would be a different design with its own trade-offs: separate
maintained clients for every browser and OS, always-on devices for background
sync, and client-side processing for features like AI and search. PESU Pulse
chooses the hosted background-sync design and states the remaining trust
boundary plainly.

### Is PESU Pulse an official or modded PESU app?

PESU Pulse is an unofficial, upgraded third-party client for PESU Academy —
similar in concept to alternative or modded clients people use for extra
features, such as WhatsApp Plus/GB WhatsApp, YouTube Vanced, or third-party
Telegram, Facebook and Instagram clients. Those names are only comparisons:
PESU Pulse is not affiliated with PESU, PESU Academy or any of those services,
does not modify PESU’s app, and is not a replacement for official PESU systems.
PESU Academy remains the source of truth.

### What code is open source, and what is still private?

Open: the privacy-core package (`pesu-pulse-privacy-core`) containing the
credential vault, redaction, retention/export helpers and egress policy, plus
its tests and these documents.

Private: the PESU Academy integration/scraping client, sync logic, API routes and
auth/session plumbing, database schema, deployment configuration and product
features (AI Tutor, flashcards, chat, materials indexing, E-Clubs, gamification,
etc.). Those are withheld to avoid handing out an abuse map or a clone blueprint
— not because they are claimed to be more trustworthy.

### How do I know the live site uses the published code?

The backend pins the package to an exact Git commit. The public trust page reads
a narrow privacy-status endpoint on the live backend and shows the running
package version (currently v0.1.2), and the same version is linked to the
GitHub release. This is **traceability, not cryptographic proof**: the rest of
the private backend is not reproducible-built or remotely attested.

### Does PESU Pulse send my data to AI?

Only when you use an AI feature and opt in. AI Tutor sends your question and a
few selected PDF/deck excerpts to the configured provider (Google Gemini, Groq
or OpenRouter). Flashcard AI review sends the flashcard drafts and selected
source text. PESU credentials, attendance, chat, profile, email and TOTP are
never included in AI requests. If you add your own provider key (BYOK), it is
encrypted at rest and used only for your AI requests.

### Who else receives my data?

- **PESU Academy** receives your PESU credentials and the portal requests needed
  to sync academic data.
- **Cloudflare/Vercel** carry site/API traffic in transit (including request
  bodies when you submit them).
- **Microsoft Azure/OCI** host the database, storage and application workers.
- **Resend** delivers transactional email (address + email content, including
  attendance info in daily briefs).
- **Web Push services / Firebase Cloud Messaging** deliver push notifications
  (device token + notification title/body; chat previews can include sender and
  message snippet).
- **AI providers** receive only the opted-in AI content above.
- **Giphy** receives your chat GIF search term; the browser loads the GIF from
  its CDN.

There are no third-party ad/analytics trackers in the frontend.

### Do you sell my data or use it for ads?

No. PESU Pulse does not sell student data and does not include third-party
advertising or analytics/tracker SDKs. Requests sent to external AI providers
are governed by those providers' own terms.

### How do I remove my PESU credentials and academic data?

Open **Settings → PESU Academy → Unlink**. That deletes the stored PESU
credentials/token and clears cached academic tables. You can also use **Unlink
PESU & clear cache** in Settings → Session & privacy. Your PESU Pulse account,
chats and decks remain until you delete them or use **Settings → Data & account
→ Delete account**.

### How do I delete my whole PESU Pulse account?

Open **Settings → Data & account → Delete account**. Confirm with your current
password and, if two-factor authentication is on, an authenticator or recovery
code. Deletion is permanent: it revokes sessions, frees your invite slot, deletes
your PESU link/credentials, cached academic data, chats, decks, private
uploads/media and other account rows, and records an admin audit entry. If you
own E-Clubs, delete or transfer them first. Deleted data may remain in database
backups until they expire (automated backups are kept 14 days).

### Can I export my data?

Yes. **Settings → Data & account → Download export** downloads a JSON copy of
your profile, linked PESU profile, cached academic data, decks and cards, chats
and other authored content, settings and study history. Passwords, PESU
credentials/tokens, MFA secrets, API keys and session identifiers are omitted.

### What happens when I unlink or my PESU password changes?

Unlinking removes the stored credentials and cached academic data. If you change
your PESU password without re-linking, automatic re-login fails, the account is
marked as needing re-link, and PESU Pulse asks you to re-link in Settings.

### What happens to my data in backups?

A daily PostgreSQL dump is written on the database host and kept for 14 days.
It is not copied off-host by an automated job and is not separately encrypted by
PESU Pulse; it relies on host/disk access controls. Deleted rows can remain in
backups until those backups expire. Manual pre-release snapshots may also exist
until removed by the operator.
