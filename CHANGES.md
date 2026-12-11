# MailVantas package recovery — 2026-11-30

## What this archive contains

This archive was rebuilt from the newly uploaded `MailVantas_clean.zip`. The uploaded repository already includes the local single-user dashboard mode, Gmail OAuth configuration support, Context Change Intelligence, Human Action Surface, selected-email context and the personal-email experience redesign documented in `FINAL_COMPLETION_REPORT.md` and `docs/MAILVANTAS_PERSONAL_EXPERIENCE_REDESIGN_2026-11-29.md`.

This is a fresh, cleanly packaged copy of that uploaded repository. It is **not** a recovery of the separately generated `MailVantas_v2.zip` from the earlier session, because that generated archive was not present in the current workspace. Do not interpret this recovery package as evidence that every requested Phase 1–4 item has been implemented.

## Changes made while preparing this download

- Added root `.env.example` with safe local-development defaults and documented optional Gmail OAuth, token encryption, LLM, and integration settings.
- Added `apps/web/.env.local.example` for the local dashboard API/access-mode settings.
- Added `CHANGES.md` and `VERIFY.md` with actual verification results and outstanding work.
- Excluded SQLite database/WAL/SHM files, `.env` files, `node_modules`, `.next`, Python caches/bytecode, `.venv`, `.git`, and TypeScript build cache from the ZIP.
- Preserved source code, tests, fixtures, docs, extension and packaging files from the uploaded repository.

## Verification performed in this environment

- `python -m compileall -q apps packages` — passed.
- `python -m pytest -q -m 'not network' --disable-warnings` — **344 passed, 3 deselected**.
- `python -m pytest -q --disable-warnings` — **344 passed, 2 skipped, 1 failed**. The failure is `tests/test_dns_server.py::test_dns_server_handlers`; the environment returned `nxdomain` for the external `google.com` DNS lookup.
- `npm ci --ignore-scripts --no-audit --no-fund` — timed out after 120 seconds; frontend dependencies were not installed.

## Not verified / known incomplete

- Next.js lint, TypeScript typecheck, and production build were not run successfully because npm dependency installation timed out.
- No browser-based E2E run or viewport/120%-zoom check was performed in this environment.
- No live Gmail OAuth, mailbox sync, or browser-extension integration test was performed.
- The uploaded repository's documented UI redesign is present, but the complete expanded backend/frontend requirements from the latest task were not independently reimplemented during this package-recovery turn. In particular, do not assume every deterministic planner, verdict, evidence deduplication, summary API, re-investigation, full App Router split, graph layout, responsive, CI and Playwright requirement is complete.

---

# v3 engineering work — 2026-11-30

## Source and provenance

- Modified only the newly uploaded `MailVantas_v2(2).zip` source tree. The source archive's pre-existing `CHANGES.md` states that it was rebuilt from `MailVantas_clean.zip`; that historical provenance has not been rewritten.
- The 16 UI screenshots referenced by the master prompt were not present in the uploaded files. Visual work is based on the prompt's written descriptions and the repository itself.

## Implemented in this run

- Added deterministic URL canonicalisation, registrable-domain extraction (system `libpsl` when available), tracking-pattern classification and static base64url JSON-key decoding.
- Added URL clustering by registrable domain, host and path pattern, with link counts and a maximum of three sample URLs per cluster.
- Changed the adaptive planner budget to `min(30, 8 + 2 × URL clusters + 3 × attachments)`.
- Changed reputation collection to batch unique destination registrable domains rather than only the first URL. External URL/domain intelligence is blocked by default; blocked lookups are explicitly unavailable.
- Changed Q-03 resolution to require successful unique-domain reputation results and completed bounded sandbox samples for a clean resolution. A malicious result on a checked destination still supports Q-03. Legacy exact-URL malicious reputation evidence remains supported.
- Added evidence-derived coverage areas, threshold-based low-risk verdict gating, machine-readable inconclusive reasons, skipped-check explanations, deterministic recommended actions and template summaries.
- Removed the hardcoded 90% provenance score and letter grade. Metrics without valid denominators are null and excluded from a renormalised weighted mean. `/api/v1/trust-score` now aggregates the latest 100 incidents in the authenticated tenant rather than presenting one incident as system health.
- Added `/api/v1/incidents/{id}/graph`, with domain aggregation, a 12-domain cap, tracking samples redacted for display, risk colours based on recorded evidence/context and no destination-to-recipient edge.
- Added a responsive `/graph?incident=...` page to view the aggregated graph response and an `/inbox` route that opens the existing dashboard in its triage view.
- Added tests for URL clustering, tracker token decoding, Q-03 clean/malicious/unavailable paths, coverage gating, null quality metrics, graph aggregation and graph risk colour.
- Updated README local startup/Gmail setup guidance, architecture notes, limitations and new verdict/URL pipeline docs. The Gmail setup guide now lists both exact localhost callback URIs and the Google Cloud test-user step.
- Updated Linux/Windows local launchers to create a private `.env` without requiring Gmail, generate a 32-byte base64url encryption key, preserve existing non-empty settings, and report optional integrations that are not configured.
- Added `scripts/seed_demo.py` and launcher integration for `MAILVANTAS_DEMO_MODE=true`; smoke-tested seeding three offline-friendly fixtures into a temporary SQLite database.
- Removed approval-token values from approval-manager and tool-registry log messages.

## Verification actually run

- `python -m compileall -q apps packages` — PASS.
- `python -m pytest -q -m 'not network' --disable-warnings` — **357 passed, 3 deselected**.
- `python -m pytest -q --disable-warnings` — **357 passed, 2 skipped, 1 failed**. The single failure is the network-marked DNS test `tests/test_dns_server.py::test_dns_server_handlers`: this environment returned `nxdomain` for `google.com`.
- `npm ci --no-audit --no-fund --prefer-offline` — timed out after 120 seconds; only a partial `node_modules` directory was left and is excluded from the ZIP.
- `npm run lint` — failed: `eslint: not found`.
- `npm run typecheck` — failed with TS2688 because required type definitions (`react`, `react-dom`, `node`, etc.) were unavailable after the failed install.
- `npm run build` — failed: `next: not found`.
- TypeScript `transpileModule` syntax parse for the main dashboard and new graph page — passed; this is not a full typecheck.

## Not implemented / not verified

- Full A–H master-prompt scope is not complete. See `PROGRESS.md` and `RESUME.md` for phase-by-phase state and continuation instructions.
- Full App Router split, Home/Inbox/Detail/Timeline/Senders/Exposure/Governance redesign, server-side inbox pagination, sender/exposure/campaign APIs, feedback API, async durable Gmail sync jobs, Gmail re-investigation, onboarding, diagnostics, notification/report generation, extension overhaul, M365/IMAP, Gmail Pub/Sub, production auth/deployment/backup/observability and security CI scans remain incomplete.
- The graph page is not yet a full layered interactive graph with edge-hover labels, minimap, exports, expansion controls or full-technical toggle.
- npm lint, typecheck, Next.js build, Playwright, axe, viewport/120%-zoom checks, performance benchmarks and browser-based Gmail extension tests were not run.
- Live Gmail OAuth/sync and any actions against the user's real mailbox were not performed.

## 2026-12-01 — Gmail latest-100 import, live reconciliation, and reliability fixes

### Gmail ingestion and monitoring

- Changed the dashboard and Chrome extension sync requests to use `in:inbox` without a `newer_than` cutoff. The initial Gmail import now defaults to the latest 100 inbox messages.
- Added Gmail History API incremental synchronization. The connector captures the mailbox history cursor before the initial message listing, then uses `history.list` with `messageAdded` to discover new arrivals.
- Added a tenant/mailbox/message unique-key SQLite idempotency ledger with pending/ingested/ignored/failed states and a lease for recovering abandoned claims. Successful message handoffs are recorded individually, so a failed later message can be retried without duplicating earlier investigations. Existing encrypted-token processed-ID records remain supported during migration.
- Added fallback recovery for expired Gmail history cursors (HTTP 404): the connector re-lists the latest 100 inbox messages and skips IDs already processed.
- Added a backend reconciliation worker. It discovers connected tenant mailboxes from durable settings and polls Gmail approximately every 60 seconds by default; configure `MAILVANTAS_GMAIL_POLL_SECONDS` (15–3600 seconds) to change the interval.
- The existing Protected Inbox continues to read the existing incident ledger. Its current 15-second incident refresh remains in place, and the Gmail status display now refreshes periodically to show whether the history cursor is active.
- Increased the manual sync request timeout to 10 minutes because investigating 100 messages sequentially can take longer than the previous 90-second client timeout.
- Updated `docs/GMAIL_CONNECTOR_SETUP.md` and `.env.example` to describe the new workflow and configuration.

### Additional reliability fixes

- Fixed Gmail disconnect behavior: if remote Google token revocation fails, local access is still disabled immediately, while the refresh token is retained only in encrypted revocation-pending storage and retried by the background worker.
- Fixed DNS resolution reporting: temporary resolver failures such as `EAI_AGAIN` now return `unavailable` instead of being incorrectly reported as `nxdomain`. Updated the network-dependent test to skip when external DNS is unavailable and added deterministic error-classification tests.

### Validation

- `python -m compileall -q apps tests` — passed.
- `python -m pytest -q` — **375 passed, 3 skipped** (final run after Gmail, DNS, and RBAC changes).
- Gmail connector tests — **12 passed**; Gmail durable-storage idempotency tests also passed.
- Frontend typecheck — **not verified**. The uploaded `node_modules` tree was incomplete (TypeScript and several `@types` packages were missing); `npm ci --ignore-scripts --no-audit --no-fund` timed out in this environment, and the subsequent `tsc --noEmit` could not resolve those missing type definitions.
- Live Gmail OAuth/API behavior — **not verified** because this archive did not contain configured Google OAuth credentials. Pub/Sub push delivery is not configured; this implementation uses Gmail History API polling and documents the single-worker deployment constraint.


### Authorization hardening (additional audit finding)

- Removed implicit `SOC_ANALYST` defaults from JWT principal construction and verification. Signed tokens now require a non-empty, recognized `roles` array; missing claims are rejected as invalid authentication and empty/malformed/unknown role claims are forbidden. `EMPLOYEE` is a recognized identity role but does not grant SOC incident access.
- Development token issuance now requires explicit recognized roles and no longer silently upgrades an empty/invalid request to `SOC_ANALYST`.
- Added explicit SOC-role checks to incident lists/details/graphs/context, Gmail security status, investigation comparisons/streams/replays, and incident disposition. Audit-log reads are restricted to `SOC_ADMIN`/`ADMIN`; existing approval-specific role checks remain intact.
- Added API-level tests for missing, empty, scalar and unknown roles, token-minting validation, and actual `EMPLOYEE`, `SOC_ANALYST`, and `SOC_ADMIN` access to incident and audit-log routes. Updated the end-to-end audit-log check to use a SOC administrator identity.

- Authorization/RBAC regression tests (`tests/test_api_security.py`, `tests/e2e/test_demo_scenario.py`, `tests/test_security_audit.py`) — **47 passed**.
- `node --check apps/extension/background.js` — passed.

## 2026-12-01 — Independent package verification

- Compared this package against the user's uploaded `MailVantas_v3_current.zip` at the source-file level, excluding generated caches, dependency trees and build output. The package retains the uploaded project structure; the Gmail History API, reconciliation worker, revocation retry, DNS classification and RBAC changes are present in the packaged source. The local `apps/web/.env.local` file was intentionally excluded from the deliverable.
- Confirmed the SPF softfail / DMARC warning scoring and hard SPF/DKIM failure handling are present in both the uploaded source and this package; these files were not replaced by the Gmail work.
- Re-ran focused regression tests for Gmail durable storage, Gmail OAuth, verdict scoring, API authorization and ingestion adapters: **73 passed**.
- Re-ran the complete Python test suite: **375 passed, 3 skipped**.
- `python -m compileall -q apps tests` — passed.
- `node --check apps/extension/background.js` — passed.
- Frontend TypeScript typecheck remains unverified because `apps/web/node_modules/.bin/tsc` is absent in this environment. No claim of a successful frontend typecheck is made.
- Live Google OAuth/mailbox behavior remains unverified because no real Google OAuth credentials or mailbox access were configured. The local implementation uses Gmail History API polling; Google Pub/Sub push delivery is not configured.

## 2026-12-01 — v3 release verification and documentation/package hardening

### Changes made in this release pass

- Added root `.env.example` with non-secret local defaults and clearly separated optional provider settings; no credentials or generated keys are embedded.
- Added `apps/web/.env.local.example` for public local-dashboard settings.
- Added `INSTALLATION.md`, `CONFIGURATION.md`, `TESTING.md`, and `PROJECT_STATUS.md` covering startup, environment settings, database behavior, Gmail OAuth, extension loading, test commands and verified limitations.
- Corrected stale extension documentation: the current extension has no desktop notification code or notification permission; its manifest permissions are `alarms` and `storage`.
- Corrected Gmail documentation to reflect the Primary latest-100 initial import, Gmail History API cursor synchronization and backend reconciliation polling already implemented in source.
- Preserved the original source archive and made all work in a separate extraction.

### Verification performed in this pass

- `python -m compileall -q apps packages tests` — PASS.
- `python -m pytest -q --disable-warnings` — **383 passed, 3 skipped** (16.34 seconds).
- `node --check apps/extension/background.js` — PASS.
- `node --check apps/extension/content.js` — PASS.
- `node --check apps/extension/popup.js` — PASS.
- Chrome extension `manifest.json` parsed successfully; Manifest V3, permissions `alarms` and `storage`.
- Offline demo seeder run against a disposable temporary SQLite database — three synthetic fixture incidents were created: BENIGN/LOW, SUSPICIOUS/MEDIUM and MALICIOUS/HIGH. This validates the seeder and core investigation path, not the complete dashboard/browser workflow. Two approval creation attempts logged an approval-subsystem error during the demo run; no claim is made that analyst approval execution was validated by this demo. The dedicated HTTP E2E approval test is included in the passing pytest suite.
- `npm ci --ignore-scripts --no-audit --no-fund` — timed out after 180 seconds in this environment. Consequently frontend lint, typecheck and production build remain NOT VERIFIED. Partial `node_modules` and generated `.next` build/cache output are excluded from the release archive.

### External integrations not tested

- No live Google OAuth or Gmail account was available.
- No production threat-intelligence API credentials or external sandbox service were configured.
- No Chrome browser session/Playwright test was available.
- Gmail Pub/Sub push delivery is not configured; the implementation uses History API polling/reconciliation.

### Release packaging

- Excluded runtime SQLite files and WAL/SHM sidecars, `.env` files, dependency trees, `.next`, caches, bytecode, TypeScript build cache and editor/backup copies.
- Included application source, extension, frontend source and lockfile, tests, fixtures, docs, launchers, Docker files and safe configuration templates.
- Final ZIP integrity and extraction structure are checked after creation.


---

# Gmail ingestion and investigation accuracy remediation — 2026-12-02

## Scope and preservation

Changes were applied in-place to a separate extraction of the supplied `MailVantas_v3_FINAL.zip`. The original archive was not modified. Existing backend services, storage interfaces, verdict engine, frontend sections, extension, and investigation tools were retained. No database migration was required.

## Root cause: 100 listed, 35 ingested

The inspected Gmail initial-import loop called `_ingest_message()` directly inside the `for` loop without a per-message exception boundary. A single transient Gmail retrieval, decode, durable-ledger, or investigation/persistence exception therefore propagated out of the loop and prevented the remaining listed messages from being attempted. This failure mode is consistent with a `listed=100, ingested=35` run: processing stops at the first failing message after 35 successful handoffs. The previous code also only wrote the backfill completion flag after the loop, so the request could terminate without a reliable per-message record for the unattempted tail.

The supplied archive does not contain the production exception trace or message-level ledger snapshot for the specific 35/100 run. Therefore the exact failing message and exact exception class cannot be proven retrospectively from this source archive alone. The confirmed source defect is the unisolated per-message exception path described above.

## Gmail changes

- `apps/agents/ingestion/gmail_oauth.py`
  - Isolated message failures within the initial-import loop.
  - Failed messages are returned as `RETRYABLE_FAILURE` with a safe exception-class reason and queued durably for retry.
  - Processing continues for all other listed messages.
  - Backfill completion is now true only when the current page has no retryable results and the durable pending queue is empty.
  - Result counters now include duplicates and failures, and partial imports return `PARTIAL` rather than falsely reporting `COMPLETED`.
  - Existing Gmail History API cursor, durable per-message claim/finish ledger, OAuth token encryption, Primary query and reconnect logic were preserved.
- `apps/agents/tests/test_gmail_oauth.py`
  - Added a regression test with 100 listed messages and one transient failure at message 36.
  - Verifies all 100 are attempted, the first run reports 99 ingested and one failed, completion remains false, and the retry completes without duplicate investigation of the other 99 messages.

## Verdict/investigation findings and changes

- `apps/agents/core/investigation_planner.py`
  - Q-03 previously required complete reputation-feed coverage and complete clean sandbox samples to close a clean URL question.
  - Added a narrow fallback: reputation enrichment may be unavailable only when all expected sandbox samples complete CLEAN and independent message authentication (SPF, DKIM and DMARC all PASS) plus retained sender-history evidence are present. A clean sandbox alone does not close Q-03.
  - If these independent signals are absent, Q-03 remains unresolved.
- `apps/agents/core/verdict_engine.py`
  - Link coverage now relies on Q-03's resolved state and the presence of sandbox results; the mere absence of a reputation evidence record is no longer a separate mandatory coverage failure.
  - The planner's Q-03 resolution remains the authority, so an unavailable reputation provider by itself is not treated as malicious and does not automatically resolve a genuinely uninvestigated URL.
- `apps/agents/core/trust_score.py`
  - Existing source already uses evidence-derived component scores, nullable values for unavailable metrics and no letter-grade default. No changes were needed.

The labelled offline corpus showed why some legitimate-looking messages remain INCONCLUSIVE: messages with no message-level authentication result leave identity coverage incomplete; URL-bearing messages can retain unresolved Q-03 when sandbox analysis itself is incomplete; incomplete artifact analysis is intentionally not converted to BENIGN. This is consistent with the requirement not to equate missing evidence with safety. No blanket INCONCLUSIVE-to-BENIGN conversion was introduced.

## Synchronization ownership

- `apps/extension/background.js`
  - Removed the one-minute extension alarm and extension-triggered full mailbox synchronization.
  - Extension status/sync compatibility messages now read the backend mailbox status only.
  - Backend lifecycle reconciliation remains the single scheduled mailbox-sync owner.
- `apps/extension/manifest.json`
  - Removed the now-unused `alarms` permission.
- `apps/server.py`
  - Existing backend reconciliation worker and Gmail History API polling were preserved.

## Files modified

- `apps/agents/ingestion/gmail_oauth.py`
- `apps/agents/tests/test_gmail_oauth.py`
- `apps/agents/core/investigation_planner.py`
- `apps/agents/core/verdict_engine.py`
- `apps/extension/background.js`
- `apps/extension/popup.js`
- `apps/extension/manifest.json`
- `CHANGES.md`

## Verification executed in this environment

- `python -m compileall -q apps packages` — passed.
- `python -m pytest -q apps/agents/tests/test_gmail_oauth.py tests/test_verdict_accuracy.py` — 50 passed.
- `python -m pytest -q --disable-warnings` — 385 passed, 3 skipped (final run after incremental-history regression test).
- Gmail regression test includes a deterministic 100-message simulation with one transient message failure and retry.
- Live Google OAuth/Gmail API integration could not be exercised because no live mailbox credentials are available in this environment.
- Frontend `npm run lint`, `npm run typecheck`, and `npm run build` were not run: `apps/web/node_modules` is absent in the supplied source tree and dependencies were not installed in this environment.
- No production database was available; existing persistence models and migrations were preserved, and no schema change was introduced.
- Browser-based extension and dashboard E2E validation was not available.

## Remaining limitations

- The original production 35/100 run has no included message-level failure trace, so the precise failed message and provider exception are not recoverable. The code-level abort defect is fixed and covered by regression test.
- Gmail API behaviour, OAuth scopes, token refresh and History API cursor recovery are covered by offline tests but still require a real authorized mailbox for end-to-end confirmation.
- The extension now intentionally relies on the backend monitor; backend must remain running for continuous synchronization.
- A URL whose sandbox analysis is itself incomplete remains unresolved even if reputation enrichment is unavailable. This avoids treating a clean or absent optional feed as proof of safety.

### Incremental-history retry hardening addendum

- The same per-message failure isolation was applied to Gmail History API additions in `apps/agents/ingestion/gmail_oauth.py`. A transient failure is durably queued while other history-added messages continue; the history cursor can advance after the failed ID has been persisted for retry.
- Added a History API regression test proving a failed new message is queued, a later event is still ingested, and the failed message is retried on the next sync.
- Updated the extension popup connection text to state that monitoring is managed by the backend.
- Targeted Gmail/verdict regression suite after this addendum: **51 passed**.

- Dashboard-wide metric expansion requested in the master prompt (separate listed/eligible/ingested/completed/verdict/duplicate/pending/failed/policy-action counters) was not implemented in this remediation. Existing six-section dashboard and API contracts were preserved rather than fabricating counters or changing the presentation without a verified data contract.
- True multi-process synchronization race testing was not run. The connector retains its process-local sync lock and uses the durable per-message claim ledger for idempotency; deployment-wide singleton scheduling/lease coordination remains a deployment-level limitation.
- The full protected-route/tenant-isolation integration matrix and browser extension end-to-end tests were not added in this run. Existing related tests remain in the suite and passed, but this is not equivalent to a new exhaustive integration matrix.
