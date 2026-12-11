"""Deterministic, evidence-grounded hints about actions an email may request.

These language cues are deliberately advisory: they never change the verdict or score.
"""
from __future__ import annotations

import html
import re
from typing import Any, Dict, List

_CUE_RULES = (
    ("PAYMENT_OR_FINANCIAL", "Payment or financial details", (
        r"\bpayment\b", r"\binvoice\b", r"\bwire transfer\b", r"\bbank details?\b",
        r"\baccount details?\b", r"\bbeneficiar(?:y|ies)\b", r"\bremittance\b",
        r"\bupi id\b", r"\bifsc\b", r"\biban\b", r"\bswift code\b",
    )),
    ("CREDENTIAL_OR_ACCOUNT", "Sign-in or account verification", (
        r"\bpassword\b", r"\bpasscode\b", r"\botp\b", r"\bone[- ]time password\b",
        r"\bverification code\b", r"\brecovery code\b", r"\bsign[ -]?in\b",
        r"\blog[ -]?in\b", r"\bverify your account\b", r"\breset your credentials\b",
    )),
    ("PERSONAL_DATA", "Sensitive personal information", (
        r"\baadhaar\b", r"\bpan number\b", r"\bpassport number\b", r"\bdate of birth\b",
        r"\bcard number\b", r"\bcvv\b", r"\bsocial security number\b",
    )),
    ("URGENCY_OR_PRESSURE", "Urgency or pressure language", (
        r"\burgent(?:ly)?\b", r"\bimmediately\b", r"\basap\b", r"\bwithin\s+\d+\s+hours?\b",
        r"\bfinal notice\b", r"\baction required\b", r"\baccount.{0,24}\b(?:blocked|suspended)\b",
        r"\bexpires? today\b",
    )),
)


def _plain_text(value: Any) -> str:
    raw = str(value or "")[:200_000]
    raw = re.sub(r"(?is)<(script|style)\b[^>]*>.*?</\1\s*>", " ", raw)
    raw = re.sub(r"(?s)<[^>]+>", " ", raw)
    return html.unescape(raw)


def extract_request_signals(email_representation: Dict[str, Any] | None) -> List[Dict[str, Any]]:
    """Return matched action cues with provenance; no risk score or verdict is produced."""
    rep = email_representation or {}
    body = rep.get("body") or {}
    text = _plain_text(body.get("text_plain") or body.get("text_html") or "")
    signals: List[Dict[str, Any]] = []

    for signal_type, label, patterns in _CUE_RULES:
        matches: List[str] = []
        for pattern in patterns:
            for match in re.finditer(pattern, text, flags=re.IGNORECASE):
                term = re.sub(r"\s+", " ", match.group(0)).strip().casefold()
                if term and term not in matches:
                    matches.append(term)
                if len(matches) >= 4:
                    break
            if len(matches) >= 4:
                break
        if matches:
            signals.append({
                "type": signal_type,
                "label": label,
                "matched_terms": matches,
                "source": "Parsed email body text",
                "interpretation": "Language cue only; review the surrounding message and context.",
            })

    urls = rep.get("urls") or []
    if urls:
        signals.append({
            "type": "LINK_INTERACTION",
            "label": "Message contains links",
            "count": len(urls),
            "source": "MIME/HTML URL extraction",
            "interpretation": "A link being present is not evidence that it is malicious.",
        })

    attachments = rep.get("attachments") or []
    if attachments:
        names = [str(item.get("filename") or "unnamed attachment")[:120]
                 for item in attachments if isinstance(item, dict)]
        signals.append({
            "type": "ATTACHMENT_INTERACTION",
            "label": "Message contains attachments",
            "count": len(attachments),
            "filenames": names[:10],
            "source": "MIME attachment metadata",
            "interpretation": "An attachment being present is not evidence that it is malicious.",
        })
    return signals
