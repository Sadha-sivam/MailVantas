# Gmail mailbox connector (read-only)

MailVantas can connect one Gmail mailbox per tenant using Google OAuth 2.0. The connector requests only `gmail.readonly` and `userinfo.email`; it does not send, delete, label, archive, or modify messages.

## 1. Configure Google Cloud

1. Create or select a Google Cloud project.
2. Enable the **Gmail API**.
3. Configure the OAuth consent screen and add your Google account under **Test users** while the app is in testing mode.
4. Create an OAuth client of type **Web application**.
5. For the local Kali setup, add **both** Authorized redirect URIs:
   - `http://localhost:8000/api/v1/mailboxes/gmail/callback`
   - `http://127.0.0.1:8000/api/v1/mailboxes/gmail/callback`
6. For a deployed HTTPS instance, also add its exact HTTPS callback URI.
7. Copy the client ID and client secret into the server environment; never put the secret in the frontend.

## 2. Configure MailVantas

Required server environment variables:

- `GOOGLE_CLIENT_ID`: OAuth web-client ID.
- `GOOGLE_CLIENT_SECRET`: OAuth web-client secret.
- `GMAIL_REDIRECT_URI`: exact callback URI registered in Google Cloud.
- `MAILVANTAS_TOKEN_ENCRYPTION_KEY`: base64url-encoded 32-byte key (or 64-character hex key) used for AES-256-GCM token encryption.

Generate a key once and store it in your secret manager:

```bash
python -c 'import secrets,base64; print(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip("="))'
```

Keep this key stable and backed up. Changing it makes already-stored Gmail credentials unreadable; users will need to reconnect. Never commit OAuth credentials or this encryption key to Git.

Google OAuth is separate from MailVantas dashboard authentication. In the personal local install, set `MAILVANTAS_ACCESS_MODE=local` and `MAILVANTAS_ENV=development`; the local dashboard does not require a MailVantas JWT. The backend still requires a loopback client, loopback Host header, and exact configured dashboard Origin. Keep Uvicorn bound to `127.0.0.1`. In token/enterprise mode, all API routes require a valid MailVantas bearer token and production secrets must be configured. OAuth state remains signed, tenant-bound, and short-lived in both modes.

Install dependencies after updating requirements:

```bash
pip install -r requirements.txt
```

The local launcher generates a 32-byte encryption key automatically. Gmail remains optional until both OAuth client values are configured. Restart the API after setting the environment variables.

## 3. Connect and sync

In personal local mode, dashboard-origin requests from the local machine do not need a separate MailVantas bearer token. In token/enterprise mode, all routes except the Google redirect callback require a valid MailVantas bearer token. Google OAuth consent is required in either mode.

1. Request an authorization URL:

   `POST /api/v1/mailboxes/gmail/connect`

   Open the returned `authorization_url` in a browser. Google redirects to the configured callback after consent.

2. Check connection state:

   `GET /api/v1/mailboxes/gmail`

3. Run the initial import (the dashboard's **Sync Gmail now** action does this):

   `POST /api/v1/mailboxes/gmail/sync`

   Default JSON body:

   ```json
   {"max_results": 100, "query": "in:inbox"}
   ```

   The first sync imports up to the latest 100 inbox messages. It records a Gmail History API cursor before listing messages, so messages arriving during that initial import are picked up by the next reconciliation pass. `max_results` is limited to 1–100; for the requested latest-100 workflow, keep it at 100 and do not add a date cutoff such as `newer_than:14d`.

4. Automatic new-mail monitoring starts with the API process. The backend checks connected mailboxes using the Gmail History API approximately every 60 seconds (`MAILVANTAS_GMAIL_POLL_SECONDS`, minimum 15 seconds). It persists the history cursor and processed Gmail message IDs, resumes after restarts, and retries a missed history range. If Google expires a history cursor, MailVantas falls back to the latest 100 inbox messages and skips message IDs already ingested.

5. Disconnect:

   `DELETE /api/v1/mailboxes/gmail`

   If Google's remote token revocation is temporarily unavailable, MailVantas immediately disables local mailbox access but retains the refresh token in encrypted revocation-pending storage and retries revocation in the background.

The connector retrieves raw RFC 822 messages and submits them to `ProviderNeutralIngestionService`, which delegates to the existing investigation engine. Successfully ingested Gmail message IDs are recorded in a tenant/mailbox-scoped SQLite idempotency table with a unique key, so concurrent/retried syncs do not create duplicate investigations. The Protected Inbox continues to use the existing incident ledger and refreshes it periodically; no second verdict engine or dashboard is introduced.

## 4. Security and current scope

- OAuth state is signed, tenant-bound, expires after 10 minutes, and is single-use.
- Access and refresh tokens are encrypted at rest using AES-256-GCM and tenant-scoped durable settings.
- API responses never return OAuth tokens.
- The connector uses read-only Gmail scopes and does not modify mailbox contents.
- Local automatic monitoring uses polling plus the Gmail History API; it does not require a public webhook and can recover changes missed while MailVantas is offline.
- The existing Pub/Sub adapter parses notification payloads, but a Google Cloud Pub/Sub topic, Gmail watch subscription, HTTPS push webhook, and watch-renewal workflow are not configured by this implementation. Deployments that need push delivery must configure those Google Cloud resources separately.
- One API process should own the local polling worker. Keep the local Uvicorn launcher on its existing single-worker configuration. For production multi-worker deployments, run a single dedicated scheduler/worker or add a distributed lock before scaling API workers.
- Configure HTTPS for production OAuth callbacks. Do not expose the development server directly to the public internet.

## 5. Chrome extension polling

The MailVantas Chrome extension can also trigger the same sync endpoint using a Chrome alarm approximately once per minute while Chrome is running. The backend monitor is independent of the extension and continues while the API process is running. Chrome may delay alarms; neither polling mechanism is equivalent to Gmail Pub/Sub push delivery. The extension setup, warning badge, evidence panel, click interstitial, and current limitations are documented in `CHROME_EXTENSION_MVP.md`.
