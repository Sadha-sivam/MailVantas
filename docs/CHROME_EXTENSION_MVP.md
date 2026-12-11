# MailVantas Gmail Guard — personal Gmail protection

The Manifest V3 extension reuses the existing Gmail read-only OAuth connector, `/api/v1/mailboxes/gmail/sync` ingestion route, incident ledger, InvestigationService and backend verdict engine. It does not replace the analysis pipeline or calculate verdicts locally.

## Current behavior

- A Chrome alarm requests a Gmail sync approximately once per minute while Chrome is running. Chrome may delay alarms; this is polling, not guaranteed instant delivery.
- The extension asks the backend to sync up to 100 messages. The connector enforces the Primary inbox query (`in:inbox category:primary`) and uses its durable initial-import/history-cursor workflow.
- The extension fetches incident/security-status data from the backend and associates incidents to visible Gmail rows using exact message/thread identifiers when exposed by Gmail. If it cannot establish an exact match, it fails closed and does not guess from sender/subject text.
- Matching rows receive a MailVantas badge. Selecting the badge opens the warning/report panel with the backend severity, risk score and recorded evidence summary without opening the email.
- Selecting a MEDIUM, HIGH or CRITICAL inbox row opens a MailVantas safety confirmation first. The safe choice is to return to the inbox; the user can explicitly choose to continue.
- Clicks on URLs exactly matching suspicious-link evidence can be intercepted with a safety confirmation. Redirect wrappers and URL transformations may not match.
- The extension does not create Chrome desktop notifications. Its manifest permissions are limited to `alarms` and `storage`.
- The dashboard includes Gmail connection status and manual sync. The six existing dashboard sections are retained.

## Prerequisites

1. MailVantas API running at `http://127.0.0.1:8000`.
2. Google OAuth configured as described in `GMAIL_CONNECTOR_SETUP.md`.
3. A bearer token with the appropriate SOC role for the same tenant as the Gmail connection. Local dashboard mode does not silently disable extension API authentication.
4. A Gmail mailbox connected through the dashboard.

## Load the extension

1. Open `chrome://extensions` and enable **Developer mode**.
2. Select **Load unpacked** and choose this repository's `apps/extension` directory.
3. Open the MailVantas extension popup, set API URL to `http://127.0.0.1:8000`, and paste the bearer token.
4. Select **Save and test connection**.
5. Connect Gmail from the dashboard, complete Google consent, then refresh the Gmail tab.
6. Keep Chrome running for alarm-based polling. Use **Sync Gmail now** in the dashboard for an immediate manual sync.

## Security and limitations

- Gmail OAuth requests read-only access. MailVantas does not silently send, delete, archive, label or quarantine messages.
- The click confirmation is a client-side browser guard. It can be bypassed by disabling/removing the extension, using another browser/device, opening the URL elsewhere, or if Gmail changes its DOM. It is not an enterprise-grade network control.
- The extension stores the configured bearer token in Chrome extension local storage. Do not use a production JWT in this development-oriented workflow; production token provisioning needs a safer session flow.
- Gmail's internal DOM is not a stable public API. Exact identifiers are used when exposed; DOM changes can cause missing badges. The extension avoids fuzzy matching to prevent incorrect badges.
- Backend Gmail History API polling and reconciliation are implemented. Google Pub/Sub push delivery and watch renewal are not configured.
- A LOW risk result is not a guarantee that an email is legitimate. Pending, failed and unanalysed messages must never be presented as safe.
- No live Chrome/Gmail browser test was run for this package; verify selectors and confirmation behavior against the current Gmail UI before relying on the extension.
