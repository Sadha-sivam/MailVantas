# Verdict and coverage model

MailVantas computes verdicts from persisted typed evidence. The optional LLM planner can select only from the read-only tool catalogue; it cannot change a verdict, score, approval or stored fact.

## Risk thresholds

- `MALICIOUS`: risk score at least 45.
- `SUSPICIOUS`: risk score at least 20 and below 45.
- `BENIGN`: below 20 only when required checks and the minimum coverage threshold are satisfied.
- `INCONCLUSIVE`: below 20 when required checks did not run, remain unresolved, or coverage is below 80%.

`BENIGN` is an API compatibility value and is not a guarantee that a message is safe. The UI should use the explanation "No threat indicators were found in the completed checks" with its coverage.

## Coverage areas

`identity`, `content`, `links`, `attachments`, and `context` each expose a status, percentage and reason. Areas without applicable artifacts are `NOT_APPLICABLE`; they are not silently treated as successful analysis. The overall value is the arithmetic mean of the five area percentages. The current implementation requires a recorded passing authentication result, completed Unicode/content check, completed URL cluster checks when URLs exist, completed attachment analysis when attachments exist, and retained sender history to reach full coverage.

An inconclusive result includes machine-readable reason codes for unresolved questions, low coverage and incomplete artifact analysis. Skipped checks are explicitly listed when no URL or attachment exists.

## Actions

Recommended actions are deterministic templates: malicious → `REPORT_PHISHING`; suspicious → `REVIEW_MANUALLY`; inconclusive → `WAIT_FOR_RECHECK`; benign → `NO_ACTION_NEEDED`. Containment remains a separate analyst-approved operation.
