# Verification record — 2026-11-30

## Commands run

```bash
python -m compileall -q apps packages
# PASS

# `bash -n scripts/start-local.sh` — PASS
# `python -m compileall -q apps packages scripts/seed_demo.py` — PASS
# `python scripts/seed_demo.py` with a temporary SQLite DB — PASS, 3 demo fixtures seeded

python -m pytest -q -m 'not network' --disable-warnings
# 357 passed, 3 deselected

python -m pytest -q --disable-warnings
# 357 passed, 2 skipped, 1 failed
# Failure: tests/test_dns_server.py::test_dns_server_handlers
# Environment DNS lookup returned nxdomain for google.com.

cd apps/web && npm ci --no-audit --no-fund --prefer-offline
# Timed out after 120 seconds.

npm run lint
# Failed: eslint: not found (dependencies unavailable).

npm run typecheck
# Failed: TS2688, missing estree/json-schema/json5/node/react/react-dom type definitions.

npm run build
# Failed: next: not found (dependencies unavailable).

# TypeScript transpileModule syntax parse for apps/web/src/app/graph/page.tsx, inbox/page.tsx and page.tsx
# PASS (syntax parse only; not a typecheck).
```

## Not run / unverified

- Full dependency-backed `npm run lint`, `npm run typecheck`, and `npm run build` (attempted; failed because `npm ci` timed out and executables/type definitions were unavailable).
- Playwright E2E and screenshots at 360/768/1280/1920 CSS px and 120% zoom
- axe-core accessibility checks
- 1,000-incident inbox performance test
- live Gmail OAuth and real mailbox sync/re-investigation
- Windows PowerShell startup
- external threat-feed tests in an environment with working network access

## Local verification after extraction

```bash
python -m compileall -q apps packages
python -m pytest -q -m 'not network'
cd apps/web
npm ci
npm run lint
npm run typecheck
npm run build
```

Do not publish `.env`, OAuth credentials, tokens, SQLite databases or the token encryption key.
