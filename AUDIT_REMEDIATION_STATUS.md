# MailVantas 0.3.0 — Audit & Remediation Status

## Source baseline
- Canonical input: `MailVantas_Gmail_Visual_Upgrade_0.3.0.zip`
- Extracted project: `mailvantas_work/` (237 files)
- Original baseline full pytest: **323 passed, 1 failed, 2 skipped**.
- Baseline failure: `tests/test_dns_server.py::test_dns_server_handlers` expects DNS resolution of `google.com`, but this execution environment returned `nxdomain`. The test is network-dependent.

## Changes implemented in this remediation pass
- `apps/extension/content.js`
  - Removed the Gmail-injected companion tray labelled **Desktop Notifications (Chrome)** and its rendering logic.
  - Removed Gmail row/report/badge mascot image injection.
  - Added lightweight inline SVG security icons corresponding to the five existing status labels.
  - Tightened row and open-message lookup: when a Gmail message ID is present, match only the exact message ID; use thread matching only when message ID is absent, avoiding a thread match silently substituting another message's investigation.
- `apps/extension/content.css`
  - Removed companion tray and mascot CSS.
  - Retained verdict color treatment and report-panel styling.
- `apps/extension/background.js`
  - Removed native Chrome notification generation, notification-baseline storage, notification deduplication and notification-only alert polling.
  - Protection cycle now performs the existing Gmail sync only.
- `apps/extension/manifest.json`
  - Removed `notifications` permission and mascot web-accessible asset declaration.
- `apps/extension/assets/`
  - Removed five unused `mascot-*.png` Gmail extension assets.

## Verification performed
- JavaScript syntax: `node --check` on `background.js`, `content.js`, and `popup.js`: **passed**.
- Manifest JSON parse: **passed**.
- Manifest notification permission: removed.
- Focused tests: **13 passed** (`tests/test_gmail_security_status.py`, Gmail OAuth tests, foundation tests).
- Full repository tests after changes: **323 passed, 1 failed, 2 skipped**. The same network-dependent DNS test failed (`google.com` returned `nxdomain`).
- No live Gmail/OAuth/browser integration test was performed.
- Frontend build was not run; frontend dependencies are not installed in the supplied workspace.

## Not yet completed
This pass does **not** constitute the requested exhaustive end-to-end audit. Backend ingestion, investigation/evidence checks, authentication/token handling, all dashboard sections and their API data integrity, report completeness, dependency/security scanning, browser-based testing, and full regression coverage still require further review. The existing architecture and verdict engine have not been rewritten or replaced.
