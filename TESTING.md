# MailVantas v3 — Testing

## Python checks

Run from the repository root:

```bash
python -m compileall -q apps packages tests
python -m pytest -q --disable-warnings
```

Useful focused suites include:

```bash
python -m pytest -q tests/test_q03_url_cluster_resolution.py tests/test_url_clustering.py
python -m pytest -q tests/test_verdict_engine_unit.py tests/test_inconclusive_verdict.py tests/test_verdict_accuracy.py
python -m pytest -q tests/test_gmail_durable_storage.py tests/test_gmail_security_status.py
python -m pytest -q tests/test_api_security.py tests/test_security_audit.py
python -m pytest -q tests/e2e/test_demo_scenario.py
```

Some tests are explicitly skipped where their optional external service or environment is unavailable. Record the actual output; do not infer test success from an earlier report.

## Frontend

From `apps/web/`:

```bash
npm ci
npm run lint
npm run typecheck
npm run build
```

A successful `npm ci` requires registry access. This packaged verification environment could not complete dependency installation, so lint, typecheck and production build have not been verified here.

## Chrome extension

Run JavaScript syntax checks and validate the manifest:

```bash
node --check apps/extension/background.js
node --check apps/extension/content.js
node --check apps/extension/popup.js
python -c "import json; json.load(open('apps/extension/manifest.json'))"
```

These checks do not replace a real Chrome/Gmail browser session. Browser interaction, Gmail DOM selectors and popup flows require manual browser testing.

## End-to-end coverage

The Python test suite includes offline demo/ingestion and investigation lifecycle tests, URL clustering and Q-03 resolution tests, verdict tests, Gmail ledger/sync behavior tests, and API authorization tests. The release verification did not connect to a live Gmail account, real Google OAuth, production threat-intelligence credentials, an external sandbox, or a Chrome browser. Those integrations are therefore not represented as live end-to-end verified.

## Safe manual demo

Start with `MAILVANTAS_DEMO_MODE=true ./scripts/start-local.sh`. The seeder uses bundled synthetic fixtures and does not require a live mailbox. Review the incident evidence and verdicts in the dashboard. Do not substitute real malware or untrusted URLs into an ordinary workstation.
