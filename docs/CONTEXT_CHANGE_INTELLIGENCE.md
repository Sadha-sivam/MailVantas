# Context Change Intelligence

## Purpose

MailVantas now exposes a sender-context comparison for Gmail investigations. The feature helps a user notice selected differences between a message and earlier messages from the same exact sender that MailVantas has already investigated.

## What is compared

- Link destination hosts present in URL/link evidence.
- Attachment filenames present in attachment evidence.
- Recipient values recorded on earlier and current Gmail investigations.
- Visible sender display names.
- Reply-To addresses, which are compared separately from the From address.

The comparison is intentionally deterministic and evidence-grounded. It does not use an LLM to invent a sender profile, and it does not modify the underlying verdict or risk score.

## History boundary

The baseline is limited to persisted MailVantas Gmail investigation records in the authenticated tenant. It is not a complete Gmail mailbox search, a complete contact history, or proof that a sender account is legitimate. A sender with no previous investigated message is reported as `NO_HISTORY`; the system does not infer that the message is malicious or benign from that fact.

## Status values

- `NO_HISTORY`: no earlier Gmail investigation from the exact sender is available.
- `CHANGES_FOUND`: one or more comparable fields differ from the available history.
- `NO_NEW_DIFFERENCES`: comparable fields were found and no new values were detected.
- `LIMITED_COMPARISON`: previous records exist, but there is insufficient comparable evidence.
- `UNAVAILABLE`: the incident does not have a usable Gmail sender identity.

A `NEW` value is a context-change signal, not proof of phishing. A changed Reply-To route is particularly important to verify before replying, but can also occur for legitimate mailing systems. Authentication success, sender familiarity, or a lack of detected changes must not be presented as a guarantee of safety. These checks do not modify the risk score or verdict.

## API

`GET /api/v1/incidents/{incident_id}/context`

The endpoint authenticates the caller, resolves the tenant from the verified principal, loads the incident within that tenant, and compares it only with that tenant's persisted Gmail investigations. It returns the baseline count, comparable fields, detected changes, and limitations.

## Tests

Unit tests cover first-time senders, new link destinations, new attachment names, unchanged link hosts, and exact-sender/Gmail-only history matching in `tests/test_context_change.py`.
