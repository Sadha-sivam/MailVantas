# MailVantas Personal Email Experience & Investigation Context Upgrade — 2026-11-29

## Purpose

This upgrade improves the existing MailVantas personal Gmail workflow while preserving the investigation engine, read-only Gmail integration, API routes, persisted incident data, evidence generation, verdict logic, planner/tool behavior, approval controls, and tenant-scoped audit data.

The central user question is:

> Which exact email did MailVantas analyse, what did it check, what evidence did it record, why did it reach this verdict, and what should I do next?

## Implemented changes

### Selected email context and data association
- Added a persistent selected-email context panel across relevant investigation views.
- The panel displays subject, sender, recipient, verdict, investigation status, incident ID, Gmail message ID, thread ID, mailbox ID, provider, and recorded analysis counts when those values are present.
- The selected email remains selected when navigating between Protected Inbox, Investigation Timeline, Attack Graph, Exposure Intelligence, and Sender Intelligence.
- Added stale-request protection so a slower detail response for a previously selected incident cannot overwrite the current selection.
- Selecting a new incident clears the previous incident's visible event history immediately.
- Detail API responses replace the event list even when the new incident has no stored events; an empty event list no longer leaves old email events on screen.
- The detail modal is now independently opened/closed from the persistent selected-email context, so closing the modal does not lose the selected investigation.
- Attack Graph and Exposure Intelligence use the selected incident's detail record when available.
- Added an explicit RFC 5322 email Date header field (`email_date`) when parseable. It is distinct from the MailVantas processing timestamp. Legacy records and emails without a parseable Date header remain `Not present / not parseable`; processing time is never presented as the received date.

### Protected Inbox
- Simplified the default table to focus on the email, plain-language finding, verdict, recommended next step, and expandable technical details.
- The verdict descriptions explicitly distinguish no threat observed in available checks, suspicious indicators, and inconclusive results.
- Technical severity, risk score, confidence, evidence count, and investigation status remain available in the expandable detail row.
- Corrected the frontend type for `explanation`: the backend returns the structured `VerdictExplanation` object, not a string.
- The incident detail view now surfaces the recorded explanation fields: observations, meaning, what was investigated, what was not investigated, unknowns, supporting evidence IDs, risk rationale, and recommended next steps.

### Sender Intelligence
- Renamed Sender Patterns to Sender Intelligence.
- Shows separate counts for benign, suspicious/malicious, and inconclusive/unrecorded investigations.
- Preserves the scope warning that the view represents only messages investigated and retained by MailVantas, not a complete Gmail contact history.
- Keeps latest subject and latest recorded activity.

### Attack Graph
- Renamed the navigation and page heading to Attack Graph.
- Maintains an explicit email selector and evidence-backed relationship map.
- Graph view uses the selected incident detail when available and does not fabricate entities or relationships.

### Exposure Intelligence
- Renamed the view to Exposure Intelligence.
- Added scope controls for the selected email only or all retained investigated emails.
- Replaces the selected incident in the aggregate list with its loaded detail record, where available.
- Groups observations into URLs, domains/network indicators, attachments, and other recorded indicators.
- URL rows summarize the hostname and keep the original URL expandable.
- Marks findings as observed and explicitly avoids implying independent reputation verification.
- Shows `UNKNOWN` exposure status as unknown and does not infer that a link was clicked or an account was compromised.
- Keeps targeted identities separate from interaction or compromise conclusions.
- Keeps domain infrastructure checks as not assessed unless a dedicated authorized assessment exists.

### Investigation Timeline & Evidence Trail
- Renamed the view to Investigation Timeline & Evidence Trail.
- Uses plain-language event summaries while retaining the original event message and raw event data in expandable technical details.
- Renamed `REPLAY` to `RECORDED HISTORY` to avoid implying that tools are rerun.
- Clarifies that a missing stage is not a pass, failure, or safety conclusion.
- Clarifies that an approval proposal is not an approval decision.
- Separates timeline tool/evidence event counts from persisted tool execution/evidence item counts and explicitly warns when the counts differ.
- The clear control only clears the visible client panel; it does not delete persisted investigation records.

### Governance, integrations, and audit
- Renamed Governance & SIEM to Governance & Trust.
- Added distinct tabs for Governance & Trust, External Integrations, and Audit & Approvals.
- Moved pending approval records into Audit & Approvals.
- Keeps Agent Trust Score explicitly labelled as an internal agent-quality diagnostic, not an email or Gmail safety score.
- Displays connector configured/enabled/last-checked/last-successful fields separately when returned by the backend.
- Clarifies that integration registry status is not proof of event forwarding or successful action delivery.
- Avoids claiming all policies are satisfied merely because no pending approval records were returned.

### Home dashboard and responsive navigation
- Renamed the activity list to Recent Email Investigations.
- Renamed aggregate threat vector summary to Observed Investigation Signals and clarifies that counts are categories, not threat totals.
- Clarifies that zero high/critical findings do not establish inbox safety.
- Displays last successful Gmail sync as `Not recorded` when the API has no timestamp.
- Added a compact mobile navigation; the desktop sidebar remains available on large screens.
- Preserved Gmail read-only behavior and the existing connect/sync actions.

## Backend compatibility

The only backend data-model addition is the optional `email_date` field, populated from the original RFC 5322 `Date` header when parseable. It does not change verdict logic, planner behavior, evidence scoring, tool execution, Gmail scopes, or approval behavior. Existing stored records remain readable because the field is optional.

No synthetic email, evidence, event, tool execution, approval, reputation result, or compromise conclusion is created by the new UI.

## Validation

- `python -m py_compile apps/agents/investigation_service.py`: passed.
- `python -m compileall -q apps packages tests`: passed.
- `pytest -q tests/test_email_date_metadata.py`: 2 passed.
- `pytest -q -m 'not network'`: 344 passed, 3 deselected.
- TypeScript/TSX syntax transpilation for the modified frontend files: passed.
- Full `tsc --noEmit` / Next.js build: not verified. The project dependencies were absent in the environment and `npm ci --ignore-scripts --no-audit --no-fund` timed out. A complete type-check and browser build must be run after dependencies install.
- Live Gmail OAuth, Gmail sync, browser rendering, and real-message UI validation have not been exercised in this environment.

## Manual verification checklist

1. Run the project with the existing local `.env` and `apps/web/.env.local` configuration.
2. Open Protected Inbox and select email A. Confirm sender, subject, recipient, message ID, incident ID, email Date (when available), verdict, and evidence/tool counts.
3. Open the modal and verify the explanation, actual tools, evidence types, unknowns, and next-step content belong to email A.
4. Open Investigation Timeline. Confirm only email A's stored events appear.
5. Select email B with no event history. Confirm email A's events disappear and the panel says no events recorded.
6. Switch to Attack Graph and Exposure Intelligence. Confirm each view is scoped to email B unless the user explicitly selects the aggregate exposure scope.
7. Switch Exposure Intelligence to all investigated emails. Confirm each row identifies its source email and incident.
8. Open Sender Intelligence and verify separate verdict counts and history scope.
9. Review each Governance tab and confirm integration state, pending approvals, and audit records remain sourced from their existing APIs.
10. Complete a real Gmail sync and validate the original Date header is preserved separately from MailVantas processing time.
