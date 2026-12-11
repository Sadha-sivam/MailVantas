> Historical implementation report. For the current release behavior and verification state, see [PROJECT_STATUS.md](PROJECT_STATUS.md), [CHANGES.md](CHANGES.md), and the current Gmail/extension setup guides.

# MailVantas — Local Personal Gmail Upgrade Report

Release date: 2026-11-29

## Scope

This follow-on release is based on the supplied `MailVantas_Personal_Gmail_Intelligence_Upgraded_2026-11-29.zip`. It preserves the existing application structure, investigation graph, verdict engine, durable storage, Gmail read-only connector, browser extension, evidence ledger, approval workflow, attack graph, exposure view, and governance APIs while improving the personal-user investigation experience.

## Implemented in this release

### 1. Local single-user dashboard mode

- Added `MAILVANTAS_ACCESS_MODE=local` for a personal local installation in development/test only.
- Removed the need for a separate MailVantas JWT in the local web dashboard.
- Kept strict JWT verification as the default token/enterprise mode.
- Local mode derives its user and tenant on the server; it does not accept a client-supplied identity.
- Tokenless requests require a loopback peer, loopback Host, and exact allow-listed dashboard Origin.
- Token-authenticated requests in local mode are also restricted to loopback peers/Host.
- Local token issuance requires the configured dashboard Origin.
- Local mode is rejected in staging/production.
- The dashboard ignores and clears stale MailVantas JWTs in local mode and hides the legacy manual JWT control.
- Gmail Google OAuth remains mandatory. Gmail access/refresh tokens remain AES-256-GCM encrypted at rest.

### 2. Project-root `.env` loading

- `apps/server.py` now loads the project-root `.env` before importing modules that read configuration.
- Added `python-dotenv` to runtime dependencies.
- Added `.env.example` with local-mode and Gmail OAuth settings.
- Gmail OAuth configuration validates the encryption-key format before sending the user to Google consent, so a malformed key fails early.

### 3. Context Change Intelligence expansion

Compared with prior MailVantas-investigated Gmail messages from the exact sender, the context report now also compares:
- Sender display name.
- Reply-To address.

Existing comparisons for link destination hosts, attachment filenames, and recipients remain. A changed field is a review signal, not proof of maliciousness, and does not change the verdict or risk score.

### 4. Human Action Surface

Added `apps/agents/core/interaction_intelligence.py` and an incident overview panel that surfaces deterministic cues for:
- Payment / financial details.
- Sign-in / account verification.
- Sensitive personal information.
- Urgency / pressure language.
- Link presence and attachment presence.

Matched terms and provenance are shown. This is advisory phrase matching only; it does not change the verdict or score. No match does not prove an email is safe or request-free.

### 5. Kali/Linux startup and documentation

- Added `scripts/start-local.sh`, which bootstraps the Python virtual environment and missing Python/web dependencies, creates the matching frontend environment file, validates local configuration, and starts both services bound to loopback.
- Added local-mode setup examples and security boundaries.
- Added product positioning documentation that avoids unsupported claims of global uniqueness.

## Validation performed

- Full non-network Python suite: **337 passed, 3 deselected**.
- Full Python suite attempted: **108 passed before one network-dependent DNS test failed** because `google.com` returned `nxdomain` in this execution environment. This is the existing network-dependent DNS test, not a local-mode regression.
- Python compileall: passed.
- TypeScript/TSX syntax transpilation: **15 files, 0 syntax errors**.
- Chrome extension JavaScript syntax: passed for `background.js`, `content.js`, and `popup.js`.
- Chrome extension Manifest V3 JSON parse: passed.
- Linux startup script `bash -n`: passed.
- Project-root `.env` autoload smoke test: passed using temporary dummy OAuth values; no credentials were included in this archive.
- Focused local auth, Gmail OAuth, context comparison, and action-cue tests: passed.

## Not verified in this environment

- `npm ci` timed out. The full Next.js type-check and production build therefore remain unverified. Global TypeScript transpilation confirms syntax only, not full type correctness or runtime rendering.
- No live Google OAuth consent or Gmail mailbox sync was possible without the user's private OAuth credentials and account session.
- Chrome extension behaviour was syntax-checked, but not end-to-end tested in a live Gmail browser profile.
- Network-dependent DNS integration test could not pass because outbound DNS resolution was unavailable.

## Important limitations retained

- Gmail sync remains manually triggered in the dashboard; the extension uses approximately one-minute alarm polling, not guaranteed real-time Gmail Pub/Sub push.
- Gmail DOM matching uses exact message/thread identifiers when exposed and fails closed when they are absent; it does not infer from sender/subject text.
- Context baselines include only prior Gmail messages MailVantas has already investigated and retained, not the entire mailbox history.
- Action Surface signals are deterministic language cues and may match benign emails. They are never verdict evidence by themselves.
- Local mode is intended only for a single-user machine. Keep the API bound to `127.0.0.1`; do not expose it to a LAN or public interface.
- The Chrome extension still uses its explicit bearer token; the local dashboard JWT prompt is removed, not the extension's request authentication.

## Required first-run setup

1. Copy the user's existing private `.env` into the extracted project (or use `.env.example` and enter the Google OAuth values).
2. Run `./scripts/start-local.sh`. It appends only missing development/local defaults, preserves existing credentials/settings, creates the frontend environment file with the matching tenant, installs missing dependencies, and starts both services. It stops with a clear message if existing explicit settings conflict with local mode.
3. Complete Google OAuth consent and perform a small Gmail sync before enabling extension polling.


## Follow-on personal email experience redesign

The latest follow-on work is documented in [`docs/MAILVANTAS_PERSONAL_EXPERIENCE_REDESIGN_2026-11-29.md`](docs/MAILVANTAS_PERSONAL_EXPERIENCE_REDESIGN_2026-11-29.md).

- Added persistent selected-email context across the investigation views, including sender, subject, recipient, incident ID, Gmail message ID, thread/mailbox provenance, verdict, status, and actual recorded evidence/tool counts.
- Fixed stale event history on selection changes and protected against out-of-order detail responses.
- Added optional `email_date`, parsed from the original RFC 5322 Date header and kept separate from MailVantas processing time. Existing records remain compatible.
- Corrected the frontend explanation schema to match the backend's structured `VerdictExplanation` object and surfaced what was observed, investigated, not investigated, unknown, and recommended next.
- Redesigned Protected Inbox for plain-language verdicts and expandable technical details.
- Renamed Sender Patterns to Sender Intelligence and added separate verdict counts.
- Added selected-email versus aggregate scope in Exposure Intelligence, grouped URL/domain/attachment/other evidence, and summarized URLs with expandable originals.
- Renamed the event view to Investigation Timeline & Evidence Trail, added plain-language event summaries, clarified recorded-history semantics, and separated event counts from persisted execution/evidence counts.
- Split Governance & Trust, External Integrations, and Audit & Approvals into separate tabs.
- Added mobile navigation and a Home-level protection summary that does not equate zero findings with safety.

## Follow-on validation

- Full non-network Python suite: **344 passed, 3 deselected**.
- Python compileall and the new email-date metadata tests: passed.
- Modified TypeScript/TSX files: syntax transpilation passed.
- Startup shell and Chrome extension JavaScript syntax checks: passed.
- Full Next.js type-check/build remains unverified because npm dependency installation timed out in this environment. See the follow-on redesign document for the exact manual validation checklist.
- Live Gmail OAuth/sync and browser rendering still require verification on the user's Kali machine with their private OAuth configuration.
