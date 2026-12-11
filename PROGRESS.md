# MailVantas v3 phase progress

| Phase | Status | Evidence / remaining work |
|---|---|---|
| 0 — Understanding | DONE | Read `docs/MASTER_ENGINEERING_PROMPT.md` and source documentation; screenshots were not attached. |
| A — Engine truth | PARTIAL | URL canonicalisation/clustering, per-domain reputation batch, adaptive budget, Q-03 and coverage/verdict gating implemented; private local launcher and demo seeding smoke-tested. Full 40-message benchmark, all new deterministic detections and evidence dedupe/count unification remain. |
| B — Data & APIs | PARTIAL | Tenant-wide engine-quality aggregate and incident graph endpoint implemented. Migrations, sender/exposure/campaign/feedback APIs, async durable sync/re-investigation jobs and generated OpenAPI types remain. |
| C — Frontend foundation | PARTIAL | Added `/graph` and `/inbox` routes plus null-safe quality display. Main App Router decomposition, query cache, shell, compact context bar and full typed API layer remain. |
| D — Screens | PARTIAL | Basic aggregated graph screen only. Home, Inbox, Detail, Links/Exposure, Sender, Timeline, Governance and Settings specifications remain mostly outstanding. |
| E — Hardening & proof | PARTIAL | 357 offline tests pass; compileall passes. One network DNS test fails due environment DNS. npm install timed out; frontend gates, Playwright, axe, screenshots and performance are unverified. |
| F — Product completeness | NOT STARTED | Extension, onboarding, diagnostics, notifications/reports, safe LLM explanation and privacy controls remain. |
| G — Integrations | NOT STARTED | Gmail push, M365/IMAP and additional threat-intel adapters remain. |
| H — Production readiness | NOT STARTED | Hosted auth, durable queue, PostgreSQL, backup/restore, deployment hardening and observability remain. |

## Test totals

- Offline pytest: 357 passed, 3 deselected.
- Full pytest: 357 passed, 2 skipped, 1 network failure (DNS NXDOMAIN).
- Python compileall: passed.
- Frontend dependency install: timed out; frontend checks not verified.
