# Action Surface Intelligence

## Purpose

The incident detail view includes a deterministic advisory layer that surfaces actions an email may be asking the recipient to take. It helps a personal Gmail user see the practical consequence of a message instead of relying on a single generic risk label.

## Signals

- Payment or financial details (payment, invoice, bank details, beneficiary, UPI, IFSC, IBAN, and related phrases).
- Sign-in or account verification (password, OTP, verification code, login, account verification).
- Sensitive personal information (Aadhaar, PAN, passport number, card number, CVV, date of birth).
- Urgency or pressure language (urgent, immediately, within a time limit, final notice, action required, account suspension).
- Link and attachment presence, with filenames where recorded.

## Safety boundary

This layer is deterministic phrase matching over parsed email text and MIME metadata. It records matched terms and source provenance. It does not infer that the request is malicious, does not claim to understand the complete business context, and never changes the risk score or verdict. An empty result does not mean the email contains no request. A positive result is a review cue, not a verdict.

## Implementation

- Engine: `apps/agents/core/interaction_intelligence.py`.
- Persisted with the incident as `request_signals`.
- Displayed in the incident overview as **Human Action Surface**.
- Tests: `tests/test_interaction_intelligence.py`.
