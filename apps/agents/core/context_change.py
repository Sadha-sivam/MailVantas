"""Evidence-grounded comparison with previously investigated Gmail messages.

This deliberately compares only MailVantas-persisted investigations. It does not
claim to represent the user's complete Gmail history or infer that a familiar
sender is trustworthy.
"""
from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List, Set
from urllib.parse import urlsplit

_URL_RE = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)


def _normal(value: Any) -> str:
    return str(value or "").strip().casefold()


def _url_hosts(incident: Any) -> Set[str]:
    hosts: Set[str] = set()
    for item in getattr(incident, "evidence_items", []) or []:
        kind = _normal(getattr(item, "type", ""))
        if "url" not in kind and "link" not in kind:
            continue
        value = str(getattr(item, "value", "") or "")
        for candidate in _URL_RE.findall(value):
            try:
                host = (urlsplit(candidate.rstrip(".,);]}")).hostname or "").casefold().rstrip(".")
                if host:
                    hosts.add(host)
            except ValueError:
                continue
    return hosts


def _attachment_names(incident: Any) -> Set[str]:
    names: Set[str] = set()
    for item in getattr(incident, "evidence_items", []) or []:
        kind = _normal(getattr(item, "type", ""))
        if "attachment" not in kind:
            continue
        metadata = getattr(item, "metadata", {}) or {}
        candidate = metadata.get("filename") or metadata.get("file_name") or getattr(item, "value", "")
        candidate = str(candidate or "").strip().strip('"\'')
        if candidate and len(candidate) <= 255 and " " not in candidate:
            names.add(candidate.casefold())
    return names


def build_context_comparison(current: Any, incidents: Iterable[Any]) -> Dict[str, Any]:
    """Compare one Gmail incident against earlier exact-sender Gmail incidents."""
    sender = _normal(getattr(current, "sender", ""))
    current_id = str(getattr(current, "incident_id", ""))
    current_created = str(getattr(current, "created_at", "") or "")
    if _normal(getattr(current, "source_provider", "")) != "gmail" or not sender or sender == "unknown":
        return {
            "status": "UNAVAILABLE", "history_count": 0,
            "history_scope": "MailVantas investigated Gmail messages only",
            "message": "Context comparison is available only for Gmail investigations with a recorded sender.",
            "checks": [], "changes": [], "limitations": ["This record does not contain a comparable Gmail sender identity."],
        }

    history = [
        item for item in incidents
        if str(getattr(item, "incident_id", "")) != current_id
        and _normal(getattr(item, "source_provider", "")) == "gmail"
        and _normal(getattr(item, "sender", "")) == sender
        and (not current_created or not str(getattr(item, "created_at", "") or "")
             or str(getattr(item, "created_at", "")) < current_created)
    ]
    history.sort(key=lambda item: str(getattr(item, "created_at", "")), reverse=True)
    if not history:
        return {
            "status": "NO_HISTORY", "history_count": 0,
            "history_scope": "MailVantas investigated Gmail messages only",
            "message": "No previous investigated Gmail messages from this exact sender are available. No baseline was assumed.",
            "checks": [], "changes": [],
            "limitations": ["This is not a search of the sender's complete Gmail history."],
        }

    previous = history[:100]
    checks: List[Dict[str, str]] = []
    changes: List[Dict[str, str]] = []

    prior_hosts: Set[str] = set().union(*(_url_hosts(item) for item in previous))
    current_hosts = _url_hosts(current)
    if current_hosts and prior_hosts:
        new_hosts = sorted(current_hosts - prior_hosts)
        checks.append({"field": "Link destinations", "status": "NEW" if new_hosts else "SEEN_BEFORE",
                       "current": ", ".join(sorted(current_hosts)), "previous": ", ".join(sorted(prior_hosts))})
        if new_hosts:
            changes.append({"type": "NEW_LINK_DESTINATION", "title": "New link destination observed",
                            "detail": "This message contains link host(s) not present in the available previous investigations: " + ", ".join(new_hosts) + ".",
                            "evidence": "URL evidence recorded in the current and previous Gmail investigations"})
    else:
        checks.append({"field": "Link destinations", "status": "NOT_COMPARABLE",
                       "current": ", ".join(sorted(current_hosts)) or "No URL evidence recorded",
                       "previous": ", ".join(sorted(prior_hosts)) or "No previous URL evidence recorded"})

    prior_files: Set[str] = set().union(*(_attachment_names(item) for item in previous))
    current_files = _attachment_names(current)
    if current_files and prior_files:
        new_files = sorted(current_files - prior_files)
        checks.append({"field": "Attachments", "status": "NEW" if new_files else "SEEN_BEFORE",
                       "current": ", ".join(sorted(current_files)), "previous": ", ".join(sorted(prior_files))})
        if new_files:
            changes.append({"type": "NEW_ATTACHMENT", "title": "New attachment name observed",
                            "detail": "Attachment(s) not present in the available previous investigations: " + ", ".join(new_files) + ".",
                            "evidence": "Attachment evidence recorded in the current and previous Gmail investigations"})
    else:
        checks.append({"field": "Attachments", "status": "NOT_COMPARABLE",
                       "current": ", ".join(sorted(current_files)) or "No attachment evidence recorded",
                       "previous": ", ".join(sorted(prior_files)) or "No previous attachment evidence recorded"})

    prior_recipients = {_normal(getattr(item, "recipient", "")) for item in previous}
    prior_recipients.discard("")
    current_recipient = _normal(getattr(current, "recipient", ""))
    if current_recipient and prior_recipients:
        changed = current_recipient not in prior_recipients
        checks.append({"field": "Recipient", "status": "NEW" if changed else "SEEN_BEFORE",
                       "current": current_recipient, "previous": ", ".join(sorted(prior_recipients))})
        if changed:
            changes.append({"type": "RECIPIENT_CHANGE", "title": "Different recipient observed",
                            "detail": "The recipient differs from recipients recorded in the available previous investigations from this sender.",
                            "evidence": "Exact recipient fields stored in prior and current Gmail investigations"})
    else:
        checks.append({"field": "Recipient", "status": "NOT_COMPARABLE",
                       "current": current_recipient or "Not recorded",
                       "previous": ", ".join(sorted(prior_recipients)) or "No previous recipient recorded"})

    # Compare visible sender name and Reply-To route separately from the From address.
    prior_display_names = {_normal(getattr(item, "sender_display_name", "")) for item in previous}
    prior_display_names.discard("")
    current_display_name = _normal(getattr(current, "sender_display_name", ""))
    if current_display_name and prior_display_names:
        changed = current_display_name not in prior_display_names
        checks.append({"field": "Sender display name", "status": "NEW" if changed else "SEEN_BEFORE",
                       "current": current_display_name, "previous": ", ".join(sorted(prior_display_names))})
        if changed:
            changes.append({"type": "NEW_DISPLAY_NAME", "title": "New sender display name observed",
                            "detail": "The visible sender name differs from names recorded in earlier investigated messages from this exact address.",
                            "evidence": "Parsed From display-name field in current and previous Gmail investigations"})
    else:
        checks.append({"field": "Sender display name", "status": "NOT_COMPARABLE",
                       "current": current_display_name or "Not recorded",
                       "previous": ", ".join(sorted(prior_display_names)) or "No previous display name recorded"})

    prior_reply_to = {_normal(getattr(item, "reply_to", "")) for item in previous}
    prior_reply_to.discard("")
    current_reply_to = _normal(getattr(current, "reply_to", ""))
    if current_reply_to and prior_reply_to:
        changed = current_reply_to not in prior_reply_to
        checks.append({"field": "Reply-To address", "status": "NEW" if changed else "SEEN_BEFORE",
                       "current": current_reply_to, "previous": ", ".join(sorted(prior_reply_to))})
        if changed:
            changes.append({"type": "REPLY_TO_CHANGE", "title": "Reply destination changed",
                            "detail": "Replies to this message would go to an address not recorded in earlier investigated messages from this exact sender. Verify through a previously known contact method before replying.",
                            "evidence": "Parsed Reply-To header in current and previous Gmail investigations"})
    else:
        checks.append({"field": "Reply-To address", "status": "NOT_COMPARABLE",
                       "current": current_reply_to or "No Reply-To header recorded",
                       "previous": ", ".join(sorted(prior_reply_to)) or "No previous Reply-To address recorded"})

    return {
        "status": "CHANGES_FOUND" if changes else "NO_NEW_DIFFERENCES" if any(c["status"] != "NOT_COMPARABLE" for c in checks) else "LIMITED_COMPARISON",
        "history_count": len(history),
        "history_scope": "MailVantas investigated Gmail messages only",
        "last_seen": str(getattr(previous[0], "created_at", "") or getattr(previous[0], "timestamp", "") or "Not recorded"),
        "message": ("Differences were found in fields that can be compared." if changes else
                    "No new differences were found in the comparable fields." if any(c["status"] != "NOT_COMPARABLE" for c in checks) else
                    "Previous investigations exist, but the available evidence is not sufficient for a field comparison."),
        "checks": checks,
        "changes": changes,
        "limitations": [
            "History includes only messages MailVantas has already investigated and retained.",
            "A new link, attachment, or recipient is a context change, not proof of malicious intent.",
            "A familiar sender is not automatically trustworthy; the account could be compromised.",
        ],
    }
