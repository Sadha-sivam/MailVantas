# MailVantas Personal Gmail UI and Evidence Graph Upgrade — 2026-11-29

## Scope

This upgrade keeps the existing MailVantas application, Gmail OAuth flow, read-only Gmail permissions, incident ledger, and existing navigation. It improves the user-facing investigation workflow and the evidence graph without adding unrelated services.

## Changes

### Home
- Added an explicit incomplete-investigation count so an inconclusive result is not mistaken for a clean result.
- Average confidence now reports how many incidents contributed to the average.
- Gmail sync requests now allow up to 90 seconds before the browser aborts the request.
- A sync timeout message explains that server processing may still be underway and asks the user to refresh status and the ledger before retrying.
- Last successful Gmail sync time is displayed when returned by the backend.

### Protected Inbox / incident detail
- Added an email-specific graph tab inside the incident detail panel.
- Incident detail header now emphasizes the email subject, sender, recipient, verdict, and incident ID rather than exposing the tenant ID as a user-facing detail.
- Attack-chain wording now distinguishes recorded/inferred investigation stages from proof that a user clicked, opened, or executed anything.

### Attack Graph
- Added an explicit investigated-email selector to the graph page.
- Replaced the misleading lateral-movement headline with an evidence-based email relationship map.
- Rebuilt the visualizer around the selected incident's graph context or, for older records, only the fields and evidence retained on that incident.
- Shows sender, sender domain, email, recipient, Reply-To, URLs, destination domains, attachments, and threat indicators only when the corresponding data exists.
- Added search, entity-category filters, zoom controls, reset view, selectable nodes, selectable relationships, and a details panel.
- Added a recorded investigation timeline using incident events and evidence timestamps.
- Legacy generic ThreatActor/Campaign/Asset nodes are excluded from the backward-compatible UI graph because they were not evidence-backed.
- Empty graph states explain missing relationship data rather than drawing invented paths.

### Backend graph generation
- Removed automatic creation of an unattributed threat actor, generic campaign, recipient-derived asset, and unsupported attack relationships from the investigation graph path.
- New incident graph context is built from the parsed message and observed evidence: sender, sender domain, recipients, Reply-To, parsed URLs, URL hostnames, MIME attachments, and evidence-backed indicators.
- Relationship properties include source/status and evidence IDs where available.
- Graph generation now runs for benign and non-benign investigations; a graph describes message structure and observed indicators, not only malicious verdicts.

### Sender Patterns
- Sender-history count wording now explicitly reports messages represented by the currently grouped sender history, avoiding implying it is a complete Gmail history.
- Added latest recorded activity time to each sender row.

### Investigation Activity
- Clarified that the stream displays recorded investigation events and that a missing stage is not a safety verdict.

### Exposure
- Renamed the view to Email-Linked Exposure Intelligence to avoid implying continuous domain infrastructure monitoring.
- Separates unique indicator values from total observations.
- Evidence rows now identify the email subject, sender, incident ID, and severity that produced the observation.

### Governance
- Clarified that Agent Trust Score is an internal agent-quality diagnostic, not a Gmail account safety score or compliance certification.

### Verdict quality — Unicode context
- Unicode risk scoring is now context-aware rather than assigning the same MEDIUM score to every Unicode anomaly.
- Directional overrides, Unicode tag sequences, and mixed-script lookalikes remain stronger indicators.
- Common zero-width formatting in body text receives a low informational weight and is explicitly described as not suspicious by itself.
- The exact Unicode finding and evidence ID remain available for review.

## Validation performed

- Python compilation: passed.
- Focused evidence graph and attack graph repository tests: passed.
- Full Python suite excluding network-marked tests: 341 passed, 3 deselected.
- TypeScript/TSX syntax transpilation for modified frontend files: passed.
- Full TypeScript type-check / Next.js build: not completed because npm dependency installation timed out in this environment; dependencies were not available for a full build.
- Full test run including network tests: one DNS resolution test failed because the environment returned NXDOMAIN for `google.com`; this is an external network/environment failure, not a graph or UI test failure.

## Runtime verification still required

- Run the updated project on the user's Kali machine.
- Complete a live Gmail sync and verify the returned last-sync timestamp.
- Inspect at least one real email with a URL and one with an attachment to confirm their graph nodes and evidence IDs.
- Confirm the current browser's installed Chrome extension and Gmail OAuth flow separately; they are not exercised by the offline test suite.
