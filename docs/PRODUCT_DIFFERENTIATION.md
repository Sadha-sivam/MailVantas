# Product positioning and differentiation

## Product focus

MailVantas is being shaped as a local-first, personal Gmail protection workspace. Its primary user is an individual who wants to understand a suspicious message before clicking, opening, replying, or paying.

## Signature workflow

1. **Investigate** technical evidence from the message, links, attachments, and authentication results.
2. **Compare** selected message attributes with previously investigated messages from the exact sender, including destination hosts, attachment names, recipients, display names, and Reply-To routes.
3. **Surface the action** the email may be requesting using deterministic, source-labelled language cues.
4. **Explain uncertainty** by distinguishing observed, not checked, not comparable, and unavailable evidence.
5. **Guide the user** to verify sensitive changes through a previously known channel.

## Honest competitive boundary

Behavioural email security, sender relationship modelling, BEC intent detection, and contextual anomaly analysis already exist in enterprise products and research. MailVantas must not claim these concepts are globally unprecedented. Its intended differentiation is the combination and presentation of: a local-first personal Gmail workflow, user-readable field-by-field change evidence, an explicit action-surface view, and visible coverage/uncertainty boundaries without requiring a SOC workflow. This is a product positioning hypothesis, not a verified claim of market uniqueness.

## Product principles

- Never label an email safe merely because the sender is familiar or SPF/DKIM/DMARC passed.
- A new link, reply route, display name, or attachment is a review signal, not proof of attack.
- Do not invent a sender baseline when history is absent.
- Do not treat a failed or unavailable check as a pass.
- Keep the deterministic verdict engine independent of LLM suggestions and advisory action cues.
- Keep Gmail access read-only and preserve human approval for any containment connector.

## Public references reviewed (positioning research)

These examples show why MailVantas must not claim that contextual or behavioural email analysis is unprecedented:

- Abnormal Security describes communication-pattern/context awareness using relationship, topic, tone, sentiment, and cadence: https://files.abnormalsecurity.com/production/images/blog/Abnormal-Behavior-Technology.pdf
- Cisco Secure Email Threat Defense describes identity/relationship modelling and behavioural analytics for impersonation and compromised-account patterns: https://www.cisco.com/c/en/us/products/collateral/security/cloud-email-security/secure-email-threat-defense-ds.html
- Proofpoint describes AI email protection using sender behaviour, communication patterns, message intent, URLs, and attachments: https://www.proofpoint.com/us/products/email-protection
- A 2026 research paper discusses context-based anomalies involving identity, behaviour, policy, psychology, and conversation flow: https://www.mdpi.com/2076-3417/16/22/11224

MailVantas should compete on the clarity and accessibility of its personal Gmail workflow, the local-first privacy boundary, and the way it shows exact observed differences and uncertainty—not on an unsupported claim that these underlying detection concepts are new.
