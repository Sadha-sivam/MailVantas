# MailVantas B-Series upgrade notes — 2026-11-29

## Existing project preserved

This release is based on the supplied `MailVantas_B-Series_Complete.zip`. It retains the existing Next.js dashboard, visual language, API, Gmail OAuth/sync flow, investigation pipeline, extension, evidence records, approval flow, attack graph, exposure view, and governance pages.

## Implemented changes

1. **Context Change Intelligence**
   - Added `apps/agents/core/context_change.py`.
   - Added tenant-scoped `GET /api/v1/incidents/{incident_id}/context`.
   - Compares recorded link destination hosts, attachment filenames, and recipient values against earlier Gmail investigations from the same exact sender.
   - Only earlier investigations are used; current/future records are excluded.
   - Reports `NO_HISTORY`, `UNAVAILABLE`, `LIMITED_COMPARISON`, `NO_NEW_DIFFERENCES`, or `CHANGES_FOUND` with field-level evidence and limitations.
   - Context changes do not modify verdicts or risk scores.

2. **Investigation detail UI**
   - Added a Context Change tab to the existing incident detail panel.
   - Displays what changed, current vs previous values, comparison availability, and limitations.

3. **Sender Patterns page**
   - Added a sender summary page derived from persisted Gmail investigations.
   - Shows investigated message count, high/critical count, observed verdicts, and latest subject.
   - Explicitly states that it is not a complete Gmail contact history.

4. **Personal Gmail-oriented dashboard wording**
   - Kept existing navigation structure, colours, components, and advanced views.
   - Updated primary labels to Home, Investigation Activity, Protected Inbox, Sender Patterns, and Email Protection.

## Validation

- Python compile check: passed for the changed backend modules.
- New context comparison tests: 5 passed.
- Full non-network test suite: **328 passed, 3 deselected**.
- Full test suite was also run: the only failure was the existing live DNS resolution test for `google.com`, which returned `nxdomain` in this execution environment. The other tests passed and 2 were skipped.
- Modified TypeScript/TSX files passed TypeScript transpile syntax checks.
- Full Next.js type-check/build was **not verified** because `npm ci` did not complete before the environment timeout and the dependencies were not available locally. Run `npm ci` and `npm run build` in the target development environment before deployment.

## Important scope limits

- Context history is limited to messages already investigated and retained by MailVantas; it is not a complete Gmail mailbox baseline.
- A new destination, attachment name, or recipient is a review signal, not proof of malicious intent.
- A familiar sender is not proof of trust; compromised accounts remain possible.
- Existing one-minute extension polling / best-effort Gmail row matching limitations remain unchanged.
