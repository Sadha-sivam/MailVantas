"""
Agent Node: Report & attack-chain reconstruction.
Builds the incident report from the computed verdict and the typed evidence in the
InvestigationState. Attack-chain stages are only emitted for evidence that was observed.
"""

import logging
from typing import Any, Dict, List

from packages.schemas.python.models import SecurityState, EmailAttackRepresentation
from packages.attack_surface.src.campaign_dedup import CampaignAggregator
from packages.threat_intel.src.mitre_attack import MitreAttackIngestor
from packages.attack_graph.src.models import AttackGraphData, GraphEdge, GraphNode

logger = logging.getLogger("InvestigationNode")


class InvestigationNode:
    def __init__(self, graph_repo=None, campaign_aggregator=None):
        self.mitre_ingestor = MitreAttackIngestor()
        # Graphs are assembled from the current message and its observed evidence.
        # Do not synthesize threat actors, campaigns, assets, or compromise paths.
        self.graph_repo = graph_repo
        self.campaign_aggregator = campaign_aggregator or CampaignAggregator.get_instance()

    @staticmethod
    def _stable_id(prefix: str, value: str) -> str:
        import hashlib
        digest = hashlib.sha256(value.strip().lower().encode("utf-8", errors="replace")).hexdigest()[:16]
        return f"{prefix}:{digest}"

    def _build_evidence_graph(self, email_dict: Dict[str, Any], evidence: Dict[str, Any]) -> Dict[str, Any]:
        """Build an incident-scoped relationship graph from observed message artifacts only."""
        nodes: List[GraphNode] = []
        edges: List[GraphEdge] = []
        message_id = str(email_dict.get("message_id") or "unknown-message")
        email_id = self._stable_id("email", message_id)
        headers = email_dict.get("headers") or {}
        header_map = {str(k).lower(): v for k, v in headers.items()}
        sender = email_dict.get("sender") or {}
        sender_address = str(sender.get("address") or "").strip()
        sender_domain = str(sender.get("domain") or (sender_address.rsplit("@", 1)[-1] if "@" in sender_address else "")).strip().lower()
        subject = str(header_map.get("subject") or email_dict.get("subject") or "Email message")

        evidence_by_subject: Dict[str, List[Any]] = {}
        header_evidence_ids = [str(getattr(item, "id", "")) for item in evidence.values()
                               if getattr(item, "evidence_type", "") == "MIME_HEADER" and getattr(item, "id", None)]
        for item in evidence.values():
            subject_key = str(getattr(item, "subject", None) or "").strip().lower()
            if subject_key:
                evidence_by_subject.setdefault(subject_key, []).append(item)

        def evidence_meta(items: List[Any]) -> Dict[str, Any]:
            return {
                "evidence_ids": [str(getattr(item, "id", "")) for item in items if getattr(item, "id", None)],
                "sources": sorted({str(getattr(item, "source", "Unknown")) for item in items}),
                "statuses": sorted({str(getattr(item, "status", "UNKNOWN")) for item in items}),
                "confidence": max([float(getattr(item, "confidence", 0) or 0) for item in items] or [0]),
            }

        nodes.append(GraphNode(id=email_id, label="Email", name=subject[:100], properties={
            "message_id": message_id, "subject": subject, "source": "Parsed email message", "status": "OBSERVED"
        }))

        if sender_address:
            sender_id = self._stable_id("sender", sender_address)
            nodes.append(GraphNode(id=sender_id, label="Sender", name=sender_address, properties={
                "email": sender_address, "display_name": sender.get("display_name"), "status": "OBSERVED", "source": "Email From field"
            }))
            edges.append(GraphEdge(source=sender_id, target=email_id, relation="SENT", properties={"status": "OBSERVED", "source": "Email From field", "evidence_ids": header_evidence_ids}))

        if sender_domain:
            domain_id = self._stable_id("domain", sender_domain)
            nodes.append(GraphNode(id=domain_id, label="Domain", name=sender_domain, properties={"domain": sender_domain, "status": "OBSERVED", "source": "Parsed sender address"}))
            if sender_address:
                edges.append(GraphEdge(source=sender_id, target=domain_id, relation="USES_DOMAIN", properties={"status": "OBSERVED", "source": "Parsed sender address"}))

        recipients = email_dict.get("recipients") or []
        for recipient in recipients:
            address = str((recipient or {}).get("address") or "").strip()
            if not address:
                continue
            identity_id = self._stable_id("recipient", address)
            nodes.append(GraphNode(id=identity_id, label="Recipient", name=address, properties={
                "email": address, "recipient_type": (recipient or {}).get("type", "to"), "status": "OBSERVED", "source": "Email recipient field"
            }))
            edges.append(GraphEdge(source=email_id, target=identity_id, relation="ADDRESSED_TO", properties={"status": "OBSERVED", "source": "Email recipient field", "evidence_ids": header_evidence_ids}))

        reply_to = str(header_map.get("reply-to") or email_dict.get("reply_to") or "").strip()
        if reply_to:
            reply_id = self._stable_id("reply-to", reply_to)
            nodes.append(GraphNode(id=reply_id, label="Reply-To", name=reply_to, properties={"email": reply_to, "status": "OBSERVED", "source": "Reply-To header"}))
            edges.append(GraphEdge(source=email_id, target=reply_id, relation="REPLY_DESTINATION", properties={"status": "OBSERVED", "source": "Reply-To header", "evidence_ids": header_evidence_ids}))

        for url_item in email_dict.get("urls") or []:
            url = str((url_item or {}).get("url") or "").strip()
            if not url:
                continue
            url_id = self._stable_id("url", url)
            matched = evidence_by_subject.get(url.lower(), [])
            props = {"url": url, "domain": (url_item or {}).get("domain"), "display_text": (url_item or {}).get("display_text"),
                     "is_mismatched": bool((url_item or {}).get("is_mismatched")), "source": "Parsed email URL", "status": "OBSERVED", **evidence_meta(matched)}
            nodes.append(GraphNode(id=url_id, label="URL", name=url[:110], properties=props))
            edges.append(GraphEdge(source=email_id, target=url_id, relation="CONTAINS_LINK", properties={"status": "OBSERVED", "source": "Parsed email body/HTML", "evidence_ids": evidence_meta(matched)["evidence_ids"]}))
            domain = str((url_item or {}).get("domain") or "").strip().lower()
            if domain:
                url_domain_id = self._stable_id("url-domain", domain)
                nodes.append(GraphNode(id=url_domain_id, label="Destination Domain", name=domain, properties={"domain": domain, "status": "OBSERVED", "source": "URL hostname parsing"}))
                edges.append(GraphEdge(source=url_id, target=url_domain_id, relation="HOSTNAME", properties={"status": "OBSERVED", "source": "URL hostname parsing"}))

        for attachment in email_dict.get("attachments") or []:
            filename = str((attachment or {}).get("filename") or "").strip()
            if not filename:
                continue
            attachment_id = self._stable_id("attachment", f"{message_id}:{filename}")
            matched = evidence_by_subject.get(filename.lower(), [])
            nodes.append(GraphNode(id=attachment_id, label="Attachment", name=filename, properties={
                "filename": filename, "content_type": (attachment or {}).get("content_type"),
                "sha256": (attachment or {}).get("sha256"), "size_bytes": (attachment or {}).get("size_bytes"),
                "is_executable": bool((attachment or {}).get("is_executable")), "has_macros": bool((attachment or {}).get("has_macros")),
                "source": "Parsed MIME attachment", "status": "OBSERVED", **evidence_meta(matched)
            }))
            edges.append(GraphEdge(source=email_id, target=attachment_id, relation="HAS_ATTACHMENT", properties={"status": "OBSERVED", "source": "MIME attachment part", "evidence_ids": evidence_meta(matched)["evidence_ids"]}))

        # Indicator nodes are limited to concrete observed evidence. Authentication and
        # structural MIME records remain in the evidence panel, not as threat indicators.
        excluded = {"MIME_HEADER", "AUTHENTICATION", "URL_NORMALIZED", "ATTACHMENT_ANALYSIS"}
        for item in evidence.values():
            ev_type = str(getattr(item, "evidence_type", "UNKNOWN"))
            if ev_type in excluded or str(getattr(item, "status", "OBSERVED")) == "UNKNOWN":
                continue
            value = str(getattr(item, "value", "") or "").strip()
            if not value:
                continue
            ev_id = str(getattr(item, "id", "indicator"))
            indicator_id = self._stable_id("indicator", f"{message_id}:{ev_id}")
            nodes.append(GraphNode(id=indicator_id, label="Threat Indicator", name=f"{ev_type}: {value[:72]}", properties={
                "evidence_id": ev_id, "indicator_type": ev_type, "value": value,
                "source": str(getattr(item, "source", "Unknown")), "status": str(getattr(item, "status", "OBSERVED")),
                "confidence": float(getattr(item, "confidence", 0) or 0), "metadata": getattr(item, "metadata", {}) or {}
            }))
            edges.append(GraphEdge(source=email_id, target=indicator_id, relation="HAS_INDICATOR", properties={
                "status": str(getattr(item, "status", "OBSERVED")), "source": str(getattr(item, "source", "Unknown")), "evidence_id": ev_id
            }))

        # De-duplicate nodes/edges while preserving order.
        unique_nodes = {node.id: node for node in nodes}
        unique_edges = {(edge.source, edge.target, edge.relation): edge for edge in edges
                        if edge.source in unique_nodes and edge.target in unique_nodes}
        return AttackGraphData(nodes=list(unique_nodes.values()), edges=list(unique_edges.values())).model_dump()

    def execute(self, state: SecurityState) -> SecurityState:
        email_dict = state.get("email_representation", {}) or {}
        verdict = state["verdict"]
        inv = state["investigation_state"]
        types = {e.evidence_type for e in inv.evidence.values()}

        sender = (email_dict.get("sender") or {})
        sender_addr = sender.get("address") or "unknown"
        sender_domain = sender.get("domain") or "unknown"
        target = ((email_dict.get("recipients") or [{}])[0].get("address")) or "unknown"

        state["scores"] = {"overall_risk_score": verdict.risk_score, "severity": verdict.severity}
        state["confidence"] = verdict.confidence
        state["evidence_sufficiency"] = verdict.evidence_sufficiency

        campaign_context: Dict[str, Any] = {}
        try:
            rep = EmailAttackRepresentation(**email_dict)
            cluster, is_new = self.campaign_aggregator.register_email(ear=rep, risk_score=verdict.risk_score, severity=verdict.severity)
            campaign_context = {
                "campaign_id": cluster.campaign_id,
                "is_new_campaign": is_new,
                "total_emails_in_campaign": cluster.total_email_count,
                "unique_recipients_count": len(cluster.recipients_targeted),
                "is_campaign_outbreak": cluster.total_email_count >= 5,
                "target_cve": verdict.cve,
            }
        except Exception as exc:
            logger.warning(f"Campaign aggregation skipped: {exc}")
        state["campaign_context"] = campaign_context

        observed_details = [e.value for e in inv.evidence.values()
                            if e.evidence_type in ("MONIKER_URI", "UNC_PATH", "UNICODE_ANOMALY", "DECEPTIVE_LINK", "ACTIVE_SCRIPT",
                                                   "ATTACHMENT_ANALYSIS", "ATTACHMENT_PE", "AUTHENTICATION")]
        mitre = self.mitre_ingestor.map_indicators_to_mitre(observed_details) if verdict.verdict != "BENIGN" else []

        state["graph_context"] = self._build_evidence_graph(email_dict, inv.evidence)

        auth = next((e for e in inv.evidence.values() if e.evidence_type == "AUTHENTICATION"), None)
        auth_result = auth.metadata.get("result") if auth else "UNKNOWN"
        chain: List[Dict[str, str]] = [{
            "stage": "DELIVERY",
            "technique": "SMTP delivery",
            "description": f"Message from {sender_addr} to {target} (sender authentication: {auth_result}).",
        }]
        if verdict.verdict != "BENIGN":
            if "UNICODE_ANOMALY" in types:
                chain.append({"stage": "DEFENSE_EVASION", "technique": "T1027 Obfuscated Files or Information",
                              "description": "Hidden/bidirectional Unicode characters present in the message."})
            if "MONIKER_URI" in types or "UNC_PATH" in types:
                chain.append({"stage": "CREDENTIAL_ACCESS", "technique": "T1187 Forced Authentication",
                              "description": "Message references a moniker or UNC destination that can make the client authenticate to a remote host."})
            if "DECEPTIVE_LINK" in types or any(f.component == "Threat-intel reputation" for f in verdict.factors):
                chain.append({"stage": "INITIAL_ACCESS", "technique": "T1566.002 Spearphishing Link",
                              "description": "Message contains a deceptive or known-malicious link."})
            if any(f.component.startswith(("Attachment", "Mark-of")) for f in verdict.factors):
                chain.append({"stage": "INITIAL_ACCESS", "technique": "T1566.001 Spearphishing Attachment",
                              "description": "Message carries a high-risk attachment."})
            if "ACTIVE_SCRIPT" in types:
                chain.append({"stage": "EXECUTION", "technique": "T1059 Command and Scripting Interpreter",
                              "description": "Script content embedded in the message body."})

        evidence_summary = [f"{f.component}: {f.reason} [{f.evidence_id}]" for f in verdict.factors]
        incomplete_evidence = []
        for evidence in inv.evidence.values():
            if (evidence.evidence_type in {"BEHAVIORAL_SANDBOX", "ATTACHMENT_ANALYSIS"}
                    and evidence.metadata.get("investigation_status") == "INCONCLUSIVE"):
                details = evidence.metadata.get("evidence") or evidence.metadata.get("risk_factors") or []
                incomplete_evidence.extend(str(item) for item in details if item)
        if incomplete_evidence:
            # Preserve the concrete failure reason (for example DNS failure) in
            # the user-facing incident summary; an empty threat-factor list is
            # not evidence that an uninspected artifact is safe.
            evidence_summary.append("Inspection incomplete: " + "; ".join(dict.fromkeys(incomplete_evidence[:3])))
        if not evidence_summary:
            evidence_summary.append("No scored threat indicators were confirmed; one or more checks may still be incomplete.")

        state["incident_report"] = {
            "title": verdict.title,
            "severity": verdict.severity,
            "overall_risk_score": verdict.risk_score,
            "confidence": verdict.confidence,
            "evidence_sufficiency": verdict.evidence_sufficiency,
            "target_identity": target,
            "mail_platform": (state.get("asset_context") or [{}])[0].get("product", "Unknown") if state.get("asset_context") else "Unknown",
            "exposure_status": "Unknown",
            "interaction_required": verdict.interaction_required,
            "cve": verdict.cve,
            "campaign": campaign_context,
            "attack_chain": chain,
            "mitre_techniques": [t.model_dump() for t in mitre],
            "evidence_summary": evidence_summary,
        }
        return state
