from types import SimpleNamespace

from fastapi.testclient import TestClient

import apps.server as server
from apps.agents.core.security_principal import create_principal_token

client = TestClient(server.app, raise_server_exceptions=False)


def headers(tenant="gmail-tenant"):
    token = create_principal_token("gmail-user", tenant, ["SOC_ANALYST"])
    return {"Authorization": f"Bearer {token}"}


def test_gmail_status_uses_exact_message_and_thread_ids(monkeypatch):
    incident = SimpleNamespace(
        incident_id="INC-123", source_provider="gmail", source_message_id="msg-1",
        source_thread_id="thread-1", source_mailbox_id="user@example.test",
        sender="sender@example.test", recipient="user@example.test", subject="Invoice",
        verdict="MALICIOUS", severity="CRITICAL", overall_risk_score=97,
        confidence=0.91, status="TRIAGED", evidence_summary=["Observed credential harvesting URL"],
        recommended_actions=[{"action": "Do not interact"}], timestamp="2026-01-01T00:00:00Z",
        updated_at="2026-01-01T00:00:00Z",
    )
    monkeypatch.setattr(server.investigation_service, "list_incidents", lambda tenant_id, limit: [incident])
    response = client.get(
        "/api/v1/gmail/security-status?thread_id=thread-1&message_id=msg-1",
        headers=headers(),
    )
    assert response.status_code == 200
    result = response.json()["results"]
    assert len(result) == 1
    assert result[0]["security_status"] == "MALICIOUS"
    assert result[0]["source_thread_id"] == "thread-1"

    unrelated = client.get(
        "/api/v1/gmail/security-status?thread_id=thread-other",
        headers=headers(),
    )
    assert unrelated.status_code == 200
    assert unrelated.json()["results"] == []


def test_gmail_status_requires_auth_and_identifiers_are_bounded():
    assert client.get("/api/v1/gmail/security-status?thread_id=thread-1").status_code == 401
    too_long = "x" * 257
    response = client.get(
        "/api/v1/gmail/security-status",
        params={"thread_id": too_long},
        headers=headers(),
    )
    assert response.status_code == 400


def test_gmail_status_does_not_mark_unknown_verdict_benign(monkeypatch):
    incident = SimpleNamespace(
        incident_id="INC-456", source_provider="gmail", source_message_id="msg-2",
        source_thread_id="thread-2", source_mailbox_id="user@example.test",
        sender="sender@example.test", recipient="user@example.test", subject="Unknown",
        verdict="BENIGN", severity="UNKNOWN", overall_risk_score=0, confidence=0,
        status="FAILED", evidence_summary=[], recommended_actions=[], timestamp="",
        updated_at="",
    )
    monkeypatch.setattr(server.investigation_service, "list_incidents", lambda tenant_id, limit: [incident])
    response = client.get(
        "/api/v1/gmail/security-status?thread_id=thread-2",
        headers=headers(),
    )
    assert response.status_code == 200
    assert response.json()["results"][0]["security_status"] == "INCONCLUSIVE"



def test_provider_neutral_ingestion_propagates_gmail_thread_id():
    from apps.agents.ingestion.ingestion_service import ProviderNeutralIngestionService

    class Runner:
        def __init__(self):
            self.kwargs = None

        def run_investigation(self, **kwargs):
            self.kwargs = kwargs
            return "accepted"

    runner = Runner()
    service = ProviderNeutralIngestionService(runner)
    result = service.ingest_email(
        tenant_id="tenant-x", raw_eml=b"From: a@example.test\r\n\r\nbody",
        provider="gmail", mailbox_id="user@example.test",
        message_id="message-abc", thread_id="thread-xyz",
    )
    assert result == "accepted"
    assert runner.kwargs["source_message_id"] == "message-abc"
    assert runner.kwargs["source_thread_id"] == "thread-xyz"
