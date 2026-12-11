# MailVantas v3 — Project Status

## Release verification snapshot

- Python compilation (`python -m compileall -q apps packages tests`): PASS.
- Full Python suite (`python -m pytest -q --disable-warnings`): **383 passed, 3 skipped** in this release run.
- Chrome extension JavaScript syntax (`node --check` for background/content/popup): PASS.
- Extension manifest JSON parse: PASS; Manifest V3 permissions are `alarms` and `storage`.
- Frontend dependency installation (`npm ci --ignore-scripts --no-audit --no-fund`): did not complete before the execution timeout. Frontend lint, typecheck and production build are NOT VERIFIED.
- Live Gmail OAuth/mailbox integration and real Chrome/Gmail browser E2E: NOT TESTED; no credentials or browser session were provided.

## Preserved architecture

The project retains the FastAPI backend, provider-neutral email ingestion, InvestigationService, planner/graph, registered tools, verdict engine, SQLite durable storage, Gmail OAuth connector, Chrome Manifest V3 extension, Next.js dashboard, fixtures and test suites. No historical database records are included in the source release archive, and no source database was modified as part of packaging.

## Implemented behavior represented in this source

- Primary Gmail initial import is bounded to the latest 100 messages using `in:inbox category:primary`.
- Gmail History API cursor synchronization and a backend reconciliation worker are implemented; expired cursor recovery is bounded and durable per-message states support retry/idempotency.
- OAuth token revocation failures are retained for retry.
- API principal roles require explicit recognized claims; protected incident and audit routes apply role checks.
- Investigation planner includes independent DNS and sender-history checks, canonical tool preference, URL cluster-based reputation and Q-03 evidence gating.
- The extension uses backend incident/verdict data; its background process polls sync and no Chrome notification permission or desktop-notification code is included.

## Limitations

- No live Google OAuth or mailbox test was possible.
- Gmail Pub/Sub push delivery is not configured; backend History API polling/reconciliation is used.
- External threat-intelligence feeds and sandbox behavior depend on provider configuration and network access. The URL sandbox is static HTTP inspection, not a full browser execution environment.
- Frontend lint/typecheck/build are unverified because npm dependency installation timed out.
- No real Chrome browser session or automated Playwright suite was run.
- The extension's local bearer-token provisioning and Gmail DOM matching remain development-oriented and subject to Gmail UI changes.
- No standalone Alembic migration framework is provided; SQLite schema initialization is implemented in the durable storage layer.

See `CHANGES.md`, `INSTALLATION.md`, `CONFIGURATION.md`, `TESTING.md`, `docs/ARCHITECTURE.md`, `docs/LIMITATIONS.md`, and the Gmail/extension setup guides.
