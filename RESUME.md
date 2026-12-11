# Resume instructions — MailVantas v3

## Exact state

Work was performed in the source tree extracted from the user-uploaded `MailVantas_v2(2).zip`. The master specification is `docs/MASTER_ENGINEERING_PROMPT.md`. The 16 referenced screenshots were not attached. Do not switch to another archive.

## Completed changes

- URL canonicalizer, registrable-domain extraction, tracking classifier/token-key decoder and URL clusterer added under `packages/email_parser/src/`.
- `apps/agents/graph.py` batches reputation by unique registrable domain, samples at most three URLs per cluster for static sandbox analysis and uses an adaptive investigation budget.
- Q-03 now resolves clean only with successful unique-domain reputation coverage and completed clean sample analysis; unavailable reputation remains unresolved.
- Verdict model includes evidence-derived coverage, reason codes, recommended action, summary and skipped checks. Low-risk messages cannot be BENIGN with less than 80% coverage or unresolved required checks.
- Trust/engine-quality metrics no longer use the fabricated 90% provenance fallback or letter grades; absent denominators are null. Endpoint aggregates up to 100 latest incidents in the tenant.
- Added tenant-scoped aggregated graph endpoint and a basic responsive `/graph?incident=...` page.
- Added tests and docs. Current offline tests: 357 passed, 3 deselected. Full suite: 357 passed, 2 skipped, 1 network DNS failure. npm ci timed out; frontend checks unverified.

## First incomplete work items

1. Phase A: build the labelled corpus benchmark (≥40 EMLs), implement remaining authentication/lookalike/attachment/campaign detections, evidence deduplication and canonical count model; add tests.
2. Phase B: implement backward-compatible DB migrations; async durable Gmail sync and re-investigation jobs; sender/exposure/campaign/feedback APIs; OpenAPI export and generated TypeScript contracts.
3. Phase C: refactor the monolithic console into App Router feature routes and typed hooks; add query caching, error boundaries and design tokens.
4. Phase D: implement all section specifications, full interactive graph controls, detail tabs, timeline narrative, sender intelligence, exposure and governance.
5. Phase E: obtain/install frontend dependencies; run lint/typecheck/build; add and run Playwright, axe, viewport screenshots, performance and security checks.
6. Phase F: extension, onboarding, diagnostics, notifications/reports, safe LLM explanation and privacy lifecycle.
7. Phase H: hosted authentication, durable queue, PostgreSQL migrations, backup/restore, hardened deployment and observability.
8. Phase G: Gmail push, M365/IMAP and additional opt-in threat-intel providers.

## Verification commands

```bash
python -m compileall -q apps packages
python -m pytest -q -m 'not network'
cd apps/web && npm ci && npm run lint && npm run typecheck && npm run build
```

The network-marked DNS test requires working DNS egress; its failure in this run was an environment NXDOMAIN response, not a code assertion in the offline suite.

## Continuation prompt

Continue the MailVantas v3 master engineering assignment using only the current `mailvantas_work` source tree and `docs/MASTER_ENGINEERING_PROMPT.md`. Read `PROGRESS.md`, `CHANGES.md`, `VERIFY.md`, `DECISIONS.md` and this `RESUME.md` first. Do not claim completion for partial phases. Start at the first incomplete Phase A item: add the ≥40-message labelled benchmark corpus and finish deterministic engine work (detection, evidence dedupe/count consistency) with tests. Then continue B, C, D, E, F, H and G in the specified order, keeping all limitations honest. Run all feasible tests, update documentation, exclude secrets and runtime data, and package the latest runnable checkpoint. Never ask for or print Gmail secrets or encryption keys.
