# MailVantas v3 — Configuration

Copy `.env.example` to `.env` and keep `.env` out of source control. The launcher creates a local private configuration on first run. Never put secrets in the frontend's `NEXT_PUBLIC_*` variables.

## Core settings

| Variable | Purpose |
|---|---|
| `MAILVANTAS_ENV`, `ENVIRONMENT` | Runtime environment. Use `development` locally; production/staging authentication fails closed without strong secrets. |
| `MAILVANTAS_ACCESS_MODE` | `local` enables the loopback single-user dashboard workflow. |
| `DEFAULT_TENANT_ID` | Tenant identifier used by local development. Authenticated API requests derive tenant identity from the verified principal. |
| `MAILVANTAS_DB_PATH` | SQLite database path. |
| `MAILVANTAS_LOCAL_ORIGINS`, `MAILVANTAS_CORS_ORIGINS` | Explicit local browser origins. |
| `MAILVANTAS_MAX_EML_BYTES` | Maximum accepted raw email size (default 25 MiB). |
| `MAILVANTAS_MAX_CONCURRENT_INVESTIGATIONS` | Investigation concurrency limit. |
| `MAILVANTAS_GMAIL_POLL_SECONDS` | Backend Gmail reconciliation interval, clamped to 15–3600 seconds (default 60). |
| `MAILVANTAS_ALLOW_EXTERNAL_URL_INTEL` | Controls optional outbound URL/domain intelligence lookups; local launcher defaults to `false`. |

## Authentication and secrets

- Development mode has a documented development JWT fallback for local tests. Do not use it in a shared or production environment.
- In production/staging, set `MAILVANTAS_AUTH_SECRET` to a cryptographically random value of at least 32 characters and set a separate strong `MAILVANTAS_APPROVAL_HMAC_SECRET`.
- Keep `MAILVANTAS_ALLOW_LOCAL_AUTH_FALLBACK=false` in production and staging. The application rejects an enabled local-auth fallback in those environments.
- Generate `MAILVANTAS_TOKEN_ENCRYPTION_KEY` as 32 random bytes encoded in base64url (or 64 hex characters). Losing or changing this key prevents decryption of stored Gmail tokens.

## Gmail OAuth

Set `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `GMAIL_REDIRECT_URI`, and `MAILVANTAS_TOKEN_ENCRYPTION_KEY`. Enable Gmail API in Google Cloud, create a Web application OAuth client, add the exact callback URI as an authorized redirect URI, and add the account as a test user when the OAuth consent screen is in testing mode. Supported local callbacks:

- `http://localhost:8000/api/v1/mailboxes/gmail/callback`
- `http://127.0.0.1:8000/api/v1/mailboxes/gmail/callback`

The connector requests read-only Gmail scopes. Initial import uses `in:inbox category:primary` and a newest-100-message page. Subsequent sync uses the stored Gmail History API cursor for new Primary messages; the backend reconciliation worker polls connected mailboxes. Promotions, Social and Updates are excluded. Expired history cursors trigger a bounded latest-page recovery while the durable message ledger prevents duplicate handoffs. Token revocation failures are retained in encrypted pending-revocation storage and retried by the worker.

## Optional providers

`OPENROUTER_API_KEY`, `OPENROUTER_MODEL`, and `OPENROUTER_FREE_MODELS_ONLY` configure the optional planner LLM. `URLHAUS_AUTH_KEY` and `ABUSEIPDB_API_KEY` configure optional threat-intelligence sources. Missing or unavailable provider results must remain unavailable/inconclusive rather than being interpreted as clean.

## Optional integrations

The environment also recognizes integration-specific endpoints and tokens for EDR, firewalls, gateways, identity providers, Microsoft 365, mailbox search and ticket webhooks. Configure only the providers you actually operate. Use least-privilege credentials, TLS endpoints, and a secret manager in production. Do not commit any credentials.

## Frontend

Copy `apps/web/.env.local.example` to `apps/web/.env.local` for local mode. `NEXT_PUBLIC_*` values are public browser configuration, not secrets. The local launcher writes this file from `DEFAULT_TENANT_ID` if it is absent.
