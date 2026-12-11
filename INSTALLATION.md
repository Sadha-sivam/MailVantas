# MailVantas v3 — Installation

## Requirements

- Linux (the included shell launcher targets Linux) or Windows PowerShell.
- Python 3.11 or newer and `venv` support.
- Node.js 20.9 or newer and npm.
- Git is optional. Docker Compose files are included for container workflows.

## Local Linux setup

1. Extract the ZIP and enter `mailvantas_work/`.
2. Copy `.env.example` to `.env`. The `scripts/start-local.sh` launcher creates a private local `.env` with a fresh token-encryption key if one does not exist; review it before use.
3. Run `chmod +x scripts/start-local.sh`.
4. Start the application with `MAILVANTAS_DEMO_MODE=true ./scripts/start-local.sh`.
5. Open `http://127.0.0.1:3000/inbox`; the API health endpoint is `http://127.0.0.1:8000/healthz`.

The launcher creates `.venv`, installs Python dependencies and runs `npm ci` for the dashboard when needed. The first npm install requires access to the npm registry. The API binds to loopback (`127.0.0.1`) in this local workflow; do not expose this configuration to a LAN or the public internet.

## Windows local setup

From PowerShell in the extracted `mailvantas_work` directory, run:

```powershell
powershell -ExecutionPolicy Bypass -File scripts/start-local.ps1
```

For the offline demo fixtures, set `$env:MAILVANTAS_DEMO_MODE='true'` before launching.

## Manual development startup

Backend:

```bash
python -m venv .venv
. .venv/bin/activate                 # Windows: .venv\\Scripts\\Activate.ps1
python -m pip install -r requirements-dev.txt
uvicorn apps.server:app --host 127.0.0.1 --port 8000
```

Frontend, in a second terminal:

```bash
cd apps/web
npm ci
npm run dev -- --hostname 127.0.0.1
```

## Database

The durable storage layer initializes its SQLite schema when the application storage is created. Set `MAILVANTAS_DB_PATH` to choose the SQLite file location. Keep the database and its WAL/SHM sidecars private and back them up together after a clean application shutdown. Do not use a project-supplied or test database as production data. The source includes storage schema initialization; no standalone Alembic migration workflow is currently provided.

## Chrome extension

1. Start the backend and configure authentication.
2. Open `chrome://extensions`, enable Developer mode, choose **Load unpacked**, and select `apps/extension/`.
3. Open the extension popup and configure the API URL and bearer token for the same tenant as the connected Gmail mailbox.
4. Connect Gmail from the dashboard and complete Google's consent flow.
5. Refresh Gmail. Extension behavior is limited by Gmail's changing DOM and Chrome alarm scheduling.

See `docs/CHROME_EXTENSION_MVP.md` and `docs/GMAIL_CONNECTOR_SETUP.md` for details.
