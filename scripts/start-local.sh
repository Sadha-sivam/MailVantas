#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

# Create a private local configuration on first run. Existing values are never overwritten.
python3 - <<'PYENV'
from pathlib import Path
import base64, os, secrets
p = Path('.env')
def key():
    return base64.urlsafe_b64encode(secrets.token_bytes(32)).decode('ascii').rstrip('=')
base = {
    'MAILVANTAS_ENV': 'development', 'ENVIRONMENT': 'development',
    'MAILVANTAS_ACCESS_MODE': 'local', 'DEFAULT_TENANT_ID': 'tenant-dev',
    'MAILVANTAS_DB_PATH': 'data/mailvantas.db',
    'MAILVANTAS_LOCAL_ORIGINS': 'http://127.0.0.1:3000,http://localhost:3000',
    'MAILVANTAS_CORS_ORIGINS': 'http://127.0.0.1:3000,http://localhost:3000',
    'MAILVANTAS_ALLOW_EXTERNAL_URL_INTEL': 'false',
    'GOOGLE_CLIENT_ID': '', 'GOOGLE_CLIENT_SECRET': '',
    'GMAIL_REDIRECT_URI': 'http://localhost:8000/api/v1/mailboxes/gmail/callback',
    'MAILVANTAS_TOKEN_ENCRYPTION_KEY': key(),
}
if not p.exists():
    os.umask(0o077)
    p.write_text('# Generated local configuration. Keep this file private.\n' + ''.join(f'{k}={v}\n' for k,v in base.items()), encoding='utf-8')
    p.chmod(0o600)
else:
    existing = p.read_text(encoding='utf-8', errors='replace')
    values = {}
    for line in existing.splitlines():
        line=line.strip()
        if line and not line.startswith('#') and '=' in line:
            k,v=line.split('=',1); values[k.strip()]=v.strip().strip('"').strip("'")
    additions = []
    for k,v in base.items():
        if k not in values:
            additions.append(f'{k}={v}')
        elif k == 'MAILVANTAS_TOKEN_ENCRYPTION_KEY' and not values[k]:
            additions.append(f'{k}={key()}')
        elif k in {'GOOGLE_CLIENT_ID','GOOGLE_CLIENT_SECRET','GMAIL_REDIRECT_URI'} and not values[k] and v:
            additions.append(f'{k}={v}')
    if additions:
        with p.open('a', encoding='utf-8') as f:
            f.write('\n# Added missing local defaults; existing settings preserved.\n'+'\n'.join(additions)+'\n')
    try: p.chmod(0o600)
    except OSError: pass
print('Local .env is present (permissions restricted where supported).')
PYENV

if [[ ! -x .venv/bin/python ]]; then
  echo "Creating Python virtual environment..."
  python3 -m venv .venv
fi
if ! .venv/bin/python -c 'import fastapi, dotenv, jwt, cryptography' >/dev/null 2>&1; then
  echo "Installing Python dependencies..."
  .venv/bin/python -m pip install -r requirements-dev.txt
fi
if ! command -v npm >/dev/null 2>&1; then
  echo "Node.js/npm is required to run the MailVantas dashboard." >&2; exit 1
fi
if ! node -e 'const [major, minor] = process.versions.node.split(".").map(Number); process.exit(major > 20 || (major === 20 && minor >= 9) ? 0 : 1)'; then
  echo "MailVantas dashboard requires Node.js 20.9 or newer." >&2; exit 1
fi

# Validate local mode and encryption key without printing any secret.
.venv/bin/python - <<'PYENV'
from pathlib import Path
from dotenv import dotenv_values
import base64, re, sys
v = dotenv_values('.env')
if str(v.get('MAILVANTAS_ACCESS_MODE','local')).lower() != 'local':
    raise SystemExit('Set MAILVANTAS_ACCESS_MODE=local for the personal dashboard.')
raw = (v.get('MAILVANTAS_TOKEN_ENCRYPTION_KEY') or '').strip()
try:
    decoded = bytes.fromhex(raw) if re.fullmatch(r'[0-9a-fA-F]{64}', raw) else base64.urlsafe_b64decode(raw + '=' * (-len(raw) % 4))
except Exception: decoded = b''
if len(decoded) != 32:
    raise SystemExit('MAILVANTAS_TOKEN_ENCRYPTION_KEY must decode to 32 bytes; regenerate it in .env.')
if not v.get('GOOGLE_CLIENT_ID') or not v.get('GOOGLE_CLIENT_SECRET'):
    print('Optional feature not configured: Gmail OAuth (dashboard/demo still starts).')
if not v.get('OPENROUTER_API_KEY'):
    print('Optional feature not configured: OpenRouter LLM (deterministic rule planner will be used).')
if not v.get('URLHAUS_AUTH_KEY'):
    print('Optional feature not configured: authenticated URLhaus feed.')
PYENV

mkdir -p data
if [[ ! -f apps/web/.env.local ]]; then
  TENANT="$(.venv/bin/python - <<'PYTENANT'
from dotenv import dotenv_values
print((dotenv_values('.env').get('DEFAULT_TENANT_ID') or 'tenant-dev').strip())
PYTENANT
)"
  printf 'NEXT_PUBLIC_MAILVANTAS_ACCESS_MODE=local\nNEXT_PUBLIC_DEFAULT_TENANT_ID=%s\n' "$TENANT" > apps/web/.env.local
fi
if [[ ! -d apps/web/node_modules/next ]]; then
  echo "Installing dashboard dependencies (npm ci)..."
  (cd apps/web && npm ci --no-audit --no-fund)
fi

API_PID=""; WEB_PID=""
cleanup() { [[ -n "$WEB_PID" ]] && kill "$WEB_PID" 2>/dev/null || true; [[ -n "$API_PID" ]] && kill "$API_PID" 2>/dev/null || true; }
trap cleanup EXIT INT TERM
.venv/bin/uvicorn apps.server:app --host 127.0.0.1 --port 8000 --reload & API_PID=$!
(cd apps/web && npm run dev -- --hostname 127.0.0.1) & WEB_PID=$!
echo "MailVantas API: http://127.0.0.1:8000"
echo "MailVantas inbox: http://127.0.0.1:3000/inbox"
echo "Local mode is loopback-only. Press Ctrl+C to stop."
if [[ "${MAILVANTAS_DEMO_MODE:-false}" == "true" ]]; then
  echo "Waiting for API before loading the offline demo fixtures..."
  for _ in $(seq 1 60); do
    if .venv/bin/python - <<'PYHEALTH' >/dev/null 2>&1
import urllib.request
urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=1).read()
PYHEALTH
    then break; fi
    sleep 1
  done
  .venv/bin/python scripts/seed_demo.py
fi
wait "$API_PID" "$WEB_PID"
