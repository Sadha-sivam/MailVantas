> Historical implementation report. For the current release behavior and verification state, see [PROJECT_STATUS.md](PROJECT_STATUS.md), [CHANGES.md](CHANGES.md), and the current Gmail/extension setup guides.

# MailVantas v3 — execution report (2026-11-30)

## Status

This is a partial, runnable engineering checkpoint, **not completion of all phases A–H**. The source was the user-uploaded `MailVantas_v2(2).zip` only. The archive's own history says it was a recovery snapshot rebuilt from `MailVantas_clean.zip`. The 16 UI screenshots mentioned by the master prompt were not attached.

## Implemented

- URL canonicalisation, registrable-domain extraction, tracker classification and static token-key decoding.
- URL cluster aggregation, unique-domain reputation batching, three-sample-per-cluster sandbox analysis, adaptive planner budget and stricter Q-03 clean-resolution conditions.
- Evidence-derived coverage and low-risk verdict gating: insufficient checks produce INCONCLUSIVE with explicit reasons; no empty-data BENIGN result.
- Engine-quality metrics with nulls for missing denominators, no hardcoded 90% provenance default, no letter grade, and a bounded tenant-wide 100-incident aggregate.
- Tenant-scoped aggregated incident graph endpoint, basic responsive `/graph?incident=...` page and `/inbox` route into the existing triage view.
- Private local startup defaults, automatic 32-byte base64url encryption key generation, optional Gmail placeholders, correct OAuth callback defaults, and offline demo seed script.
- Removed approval bearer token values from application log messages.
- Added tests and updated architecture, Gmail setup, verdict, URL pipeline, limitations, decisions, progress and verification documentation.

## Verification

- `python -m compileall -q apps packages scripts/seed_demo.py` — passed.
- `bash -n scripts/start-local.sh` — passed.
- `python -m pytest -q -m 'not network' --disable-warnings` — **357 passed, 3 deselected**.
- Full pytest — **357 passed, 2 skipped, 1 failed**. The failure is the network-marked DNS test; the environment returned NXDOMAIN for `google.com`.
- Demo seed smoke test — passed against a temporary SQLite database; three fixtures were investigated.
- TypeScript transpile syntax check — passed for the new graph page and existing dashboard page.

## Partial / not done

- Phase A: no ≥40-message labelled benchmark; remaining authentication, impersonation, attachment, campaign and evidence-deduplication work remains.
- Phase B: no migrations, async durable Gmail sync/re-investigation, feedback, sender/exposure/campaign APIs or OpenAPI-generated types.
- Phases C/D: the main 1,463-line dashboard was not fully refactored; most screen specifications and the full interactive graph remain.
- Phase E: `npm ci` timed out after 120 seconds; lint, full typecheck, Next.js build, Playwright, axe, viewport/zoom and performance tests were not verified.
- Phase F: extension overhaul, onboarding, diagnostics, notifications/reports, LLM explanation and full privacy lifecycle remain.
- Phase G: Gmail push, M365/IMAP and additional threat-intel providers remain.
- Phase H: hosted authentication, durable queue, PostgreSQL, backup/restore, production deployment and observability remain.

See `PROGRESS.md`, `VERIFY.md` and `RESUME.md` for the precise continuation state and commands.
