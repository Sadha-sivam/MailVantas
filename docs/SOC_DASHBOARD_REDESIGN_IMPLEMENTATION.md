# MailVantas SOC Dashboard Redesign — Implementation Notes

## Scope delivered
This pass improves the existing dashboard without replacing the backend, Gmail OAuth flow, Gmail extension, investigation engine, or persistence layer.

### Overview
- Renamed the primary total to **Incident records** so it is not misrepresented as a total Gmail message count.
- Added a verdict distribution derived from the persisted incident `verdict` field.
- Separates Gmail-sourced records from other/unknown ingestion sources.
- Missing legacy verdict values are counted as inconclusive/unrecorded rather than inferred from severity.

### Live Telemetry
- Added recorded-event, tool-execution, evidence-event, and failure counters.
- Improved the idle state to state explicitly that no agent activity is running.
- Unknown event types no longer map to the THINK pipeline stage.
- Existing SSE events remain the source of activity; no synthetic events were added.

### Triage Matrix
- Added the backend verdict as a distinct column, separate from severity and detection category.
- Clarified that each row represents a persisted incident and that the selected row opens the existing evidence/decision/tool detail modal.

### Attack Graph
- Renamed the visualization to emphasize investigation entity relationships.
- Clarified the distinction between backend graph relationships and a sequence-only attack-chain fallback.
- The fallback is explicitly described as ordered steps, not verified entity relationships.
- Graph selection follows the currently selected investigation when available.

### Exposure Radar
- Added a targeted-identity table from incident recipient/target fields.
- Added evidence-linked URL/domain/IP/attachment/identity indicators when those types are present in evidence records.
- Explicitly states that targeting is not proof of click, credential submission, exposure, or compromise.
- Keeps domain infrastructure checks marked as not assessed unless a separate assessment is connected.

### Governance & SIEM
- Replaced the hard-coded active-policy banner with a neutral policy-record review state.
- Clarified that the agent trust score is not an organizational compliance rating.
- Added live integration registry records from `GET /api/v1/integrations`, including their actual status and health message.
- Added tenant-scoped audit records from `GET /api/v1/audit-logs`.
- Clearly distinguishes audit history from SIEM delivery history. No SIEM delivery capability is claimed.

## Files changed
- `apps/web/src/app/page.tsx`
- `apps/web/src/components/AgentLiveStreamVisualizer.tsx`
- `apps/web/src/components/AttackGraphVisualizer.tsx`
- `apps/web/src/components/ExposureView.tsx`
- `apps/web/src/lib/api/incidents.ts`
- `apps/web/src/lib/api/types.ts`

## Preserved
- FastAPI backend and existing API routes.
- Gmail OAuth and synchronization implementation.
- Chrome extension manifest, popup, background worker, content script, and mascot assets.
- Existing investigation pipeline, evidence model, risk provenance, approval workflow, and tenant-scoped storage.

## Validation
- Python compile check: passed.
- Chrome extension JavaScript syntax checks: passed.
- TypeScript/TSX syntax transpilation checks on all changed frontend files: passed.
- Full Python test suite: **323 passed, 1 failed, 2 skipped**.
- The single failure is the existing network-dependent DNS test `tests/test_dns_server.py::test_dns_server_handlers`; this environment returned `nxdomain` for `google.com` instead of `resolved`.
- Full Next.js production build could not be run in this environment because `npm ci` did not complete before timeout and required React/Node type packages were unavailable. Run `npm ci && npm run build` in the normal project environment to complete this validation.

## Known limitations not represented as completed features
- Gmail OAuth, real Gmail mailbox sync, and live Chrome/Gmail DOM behavior still require the user's configured Google account and browser profile for end-to-end verification.
- Gmail sync remains the existing polling/sync implementation; this pass does not add Gmail Pub/Sub push.
- Domain ownership verification and DNS/SPF/DKIM/DMARC assessment are not added.
- SIEM event delivery, export history, and provider-specific forwarding are not added; the UI reports only the existing integration registry and audit log.
- Exposure is limited to evidence and recipient/target data already persisted by investigations. It does not infer click or compromise state.
- The frontend build result is unverified until dependencies are installed and `npm run build` succeeds.
