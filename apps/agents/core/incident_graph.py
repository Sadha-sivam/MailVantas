"""Build a compact, evidence-grounded per-incident link graph."""
from __future__ import annotations
import json
import re
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit
from packages.email_parser.src.url_clusterer import cluster_urls
from packages.email_parser.src.url_canonicalizer import registrable_domain

_ALLOWLIST_PATH = Path(__file__).resolve().parents[3] / "packages" / "email_parser" / "data" / "trusted_platform_domains.json"


def _allowlist() -> set[str]:
    try:
        data = json.loads(_ALLOWLIST_PATH.read_text(encoding="utf-8"))
        return {str(x).lower() for x in data.get("domains", [])}
    except (OSError, ValueError, TypeError):
        return set()


def _redact_url(url: str) -> str:
    parsed = urlsplit(url)
    path = re.sub(r"(?<=/)[A-Za-z0-9_-]{20,}(?=/|$)", "[token]", parsed.path)
    query = "&".join(f"{key}=[redacted]" for key, _ in __import__("urllib.parse", fromlist=["parse_qsl"]).parse_qsl(parsed.query))
    return urlunsplit((parsed.scheme, parsed.netloc, path, query, ""))


def build_incident_graph(incident, max_domains: int = 12) -> dict:
    evidence = list(getattr(incident, "evidence_items", []) or [])
    urls = []
    url_to_evidence: dict[str, list[str]] = {}
    deceptive_urls = set()
    malicious_urls = set()
    display_mismatch_domains = set()
    for item in evidence:
        kind = str(getattr(item, "type", "")).upper()
        metadata = getattr(item, "metadata", {}) or {}
        url = metadata.get("url") or (getattr(item, "value", "") if kind in {"URL_NORMALIZED", "URL"} else "")
        if isinstance(url, str) and url.lower().startswith(("http://", "https://")):
            urls.append(url)
            url_to_evidence.setdefault(url, []).append(getattr(item, "evidence_id", ""))
            if kind in {"DECEPTIVE_LINK", "BRAND_IMPERSONATION"} or metadata.get("is_mismatched"):
                deceptive_urls.add(url)
                if metadata.get("domain"):
                    display_mismatch_domains.add(registrable_domain(str(metadata["domain"])))
            if kind in {"URL_REPUTATION", "BEHAVIORAL_SANDBOX"} and (
                metadata.get("is_malicious") is True or str(metadata.get("verdict", "")).upper() in {"MALICIOUS", "SUSPICIOUS", "BLOCKED_SSRF"}
            ):
                malicious_urls.add(url)
    clusters = cluster_urls(list(dict.fromkeys(urls)))
    sender_domain = registrable_domain(str(getattr(incident, "sender", "")).rsplit("@", 1)[-1])
    recipient_domain = str(getattr(incident, "recipient", "")).rsplit("@", 1)[-1]
    allowed = _allowlist()
    nodes = [
        {"id": "sender", "type": "sender", "label": str(getattr(incident, "sender", "Unknown sender")), "risk": "grey", "reason": "Message sender recorded in the incident."},
        {"id": "email", "type": "email", "label": str(getattr(incident, "subject", "Email"))[:100], "risk": "grey", "reason": "Investigated email."},
        {"id": "recipient", "type": "recipient", "label": str(getattr(incident, "recipient", "Unknown recipient")), "risk": "grey", "reason": "Recorded recipient; this does not imply interaction."},
    ]
    edges = [
        {"source": "sender", "target": "email", "type": "SENT"},
        {"source": "email", "target": "recipient", "type": "ADDRESSED_TO"},
    ]
    clusters.sort(key=lambda c: (-int(c.get("link_count", 0)), c.get("registrable_domain", "")))
    visible = clusters[:max(0, min(12, max_domains))]
    hidden_count = max(0, len(clusters) - len(visible))
    for index, cluster in enumerate(visible):
        domain = cluster["registrable_domain"] or cluster["host"]
        members = [u for u in urls if registrable_domain(urlsplit(u).hostname or "") == domain]
        domain_evidence = sorted({eid for u in members for eid in url_to_evidence.get(u, []) if eid})
        is_red = any(u in deceptive_urls or u in malicious_urls for u in members) or domain in display_mismatch_domains
        if is_red:
            risk, reason = "red", "A recorded reputation, impersonation, or display-text mismatch signal applies to this destination."
        elif domain and (domain == sender_domain or domain in allowed):
            risk, reason = "green", "Same registrable domain as the sender or a domain on the reviewed delivery-platform allowlist; this is contextual, not a safety guarantee."
        elif not any(u in url_to_evidence for u in members):
            risk, reason = "grey", "No URL evidence was available to assess this domain."
        else:
            risk, reason = "amber", "A third-party destination unrelated to the sender; no malicious reputation was established by the recorded evidence."
        node_id = f"domain-{index}"
        nodes.append({
            "id": node_id, "type": "domain", "label": domain, "risk": risk,
            "link_count": int(cluster.get("link_count", 0)), "evidence_ids": domain_evidence,
            "sample_urls": [_redact_url(u) for u in cluster.get("sample_urls", [])],
            "tracking_pattern": cluster.get("classification"), "path_pattern": cluster.get("path_pattern"),
            "why_colour": reason,
        })
        edges.append({"source": "email", "target": node_id, "type": "LINKS_TO",
                      "risk": "red" if risk == "red" else risk,
                      "width": 4 if risk == "red" else 1})
    if hidden_count:
        nodes.append({"id": "more-domains", "type": "more", "label": f"+{hidden_count} more", "hidden_count": hidden_count, "risk": "grey"})
        edges.append({"source": "email", "target": "more-domains", "type": "LINKS_TO"})
    return {
        "incident_id": getattr(incident, "incident_id", ""),
        "verdict": getattr(incident, "verdict", "INCONCLUSIVE"),
        "summary": {
            "sender": getattr(incident, "sender", ""),
            "spf_dkim_dmarc": next((str(getattr(e, "value", "")) for e in evidence if str(getattr(e, "type", "")).upper() == "AUTHENTICATION"), "Not available"),
            "link_count": len(urls), "distinct_domains": len(clusters),
            "unrelated_domains": [c.get("registrable_domain") for c in clusters if c.get("registrable_domain") not in {sender_domain} | allowed],
            "attachments": len([e for e in evidence if str(getattr(e, "type", "")).upper().startswith("ATTACHMENT")]),
        },
        "nodes": nodes, "edges": edges, "aggregated": True, "domain_cap": max_domains,
        "honesty_note": "Edges represent recorded message relationships, not proof that a link was clicked or a recipient was compromised.",
    }
