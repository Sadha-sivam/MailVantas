from types import SimpleNamespace

from apps.agents.nodes.investigation_node import InvestigationNode


def test_graph_maps_url_and_attachment_to_the_specific_email():
    node = InvestigationNode()
    evidence = {
        "E-201": SimpleNamespace(
            id="E-201", evidence_type="URL_NORMALIZED", subject="https://example.test/login",
            value="https://example.test/login", source="HTMLAnalyzer", status="OBSERVED",
            confidence=0.92, metadata={"domain": "example.test"},
        ),
        "E-202": SimpleNamespace(
            id="E-202", evidence_type="ATTACHMENT_ANALYSIS", subject="invoice.pdf",
            value="Attachment 'invoice.pdf' (PDF) risk 0", source="AttachmentAnalyzer", status="OBSERVED",
            confidence=0.9, metadata={"filename": "invoice.pdf", "sha256": "abc123"},
        ),
        "E-203": SimpleNamespace(
            id="E-203", evidence_type="UNICODE_ANOMALY", subject=None,
            value="Zero-width character detected", source="MimeParser", status="OBSERVED",
            confidence=0.8, metadata={},
        ),
    }
    email = {
        "message_id": "gmail-message-123",
        "headers": {"Subject": "Review this invoice", "Reply-To": "billing@example.test"},
        "sender": {"address": "sender@example.test", "display_name": "Billing", "domain": "example.test"},
        "recipients": [{"address": "user@example.net", "type": "to"}],
        "urls": [{"url": "https://example.test/login", "domain": "example.test"}],
        "attachments": [{"filename": "invoice.pdf", "content_type": "application/pdf", "sha256": "abc123", "size_bytes": 1200}],
    }

    graph = node._build_evidence_graph(email, evidence)
    nodes = {item["id"]: item for item in graph["nodes"]}
    edges = graph["edges"]
    labels = {item["label"] for item in graph["nodes"]}

    assert "Email" in labels
    assert "Sender" in labels
    assert "Recipient" in labels
    assert "Reply-To" in labels
    assert "URL" in labels
    assert "Destination Domain" in labels
    assert "Attachment" in labels
    assert "Threat Indicator" in labels
    assert not ({"ThreatActor", "Campaign", "Asset"} & labels)

    email_node = next(item for item in graph["nodes"] if item["label"] == "Email")
    attachment_node = next(item for item in graph["nodes"] if item["label"] == "Attachment")
    url_node = next(item for item in graph["nodes"] if item["label"] == "URL")
    assert attachment_node["properties"]["filename"] == "invoice.pdf"
    assert "E-202" in attachment_node["properties"]["evidence_ids"]
    assert url_node["properties"]["url"] == "https://example.test/login"
    assert any(edge["source"] == email_node["id"] and edge["target"] == attachment_node["id"] and edge["relation"] == "HAS_ATTACHMENT" for edge in edges)
    assert any(edge["source"] == email_node["id"] and edge["target"] == url_node["id"] and edge["relation"] == "CONTAINS_LINK" for edge in edges)
