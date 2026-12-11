from types import SimpleNamespace

import pytest

from apps.agents.ingestion.ingestion_service import ProviderNeutralIngestionService


class FakeInvestigationService:
    def __init__(self):
        self.calls = []

    def run_investigation(self, **kwargs):
        self.calls.append(kwargs)
        return SimpleNamespace(incident_id="INC-TEST", tenant_id=kwargs["tenant_id"])


def test_provider_ingestion_delegates_to_existing_engine_with_provenance():
    runner = FakeInvestigationService()
    service = ProviderNeutralIngestionService(runner)
    result = service.ingest_email(
        tenant_id="tenant-a",
        raw_eml=b"From: sender@example.test\r\nTo: user@example.test\r\n\r\nHello",
        provider="GMAIL",
        mailbox_id="mailbox-1",
        message_id="message-9",
        ingestion_source="webhook",
    )

    assert result.incident_id == "INC-TEST"
    assert len(runner.calls) == 1
    assert runner.calls[0]["tenant_id"] == "tenant-a"
    assert runner.calls[0]["source_provider"] == "gmail"
    assert runner.calls[0]["source_mailbox_id"] == "mailbox-1"
    assert runner.calls[0]["source_message_id"] == "message-9"
    assert runner.calls[0]["ingestion_source"] == "webhook"


@pytest.mark.parametrize("tenant_id,raw_eml,provider,source", [
    ("", b"message", "gmail", "mailbox_sync"),
    ("tenant-a", b"", "gmail", "mailbox_sync"),
    ("tenant-a", "not-bytes", "gmail", "mailbox_sync"),
    ("tenant-a", b"message", "unknown-provider", "mailbox_sync"),
    ("tenant-a", b"message", "gmail", "unknown-source"),
])
def test_provider_ingestion_rejects_invalid_input(tenant_id, raw_eml, provider, source):
    runner = FakeInvestigationService()
    service = ProviderNeutralIngestionService(runner)
    with pytest.raises(ValueError):
        service.ingest_email(tenant_id=tenant_id, raw_eml=raw_eml, provider=provider, ingestion_source=source)
    assert runner.calls == []


def test_provider_ingestion_enforces_payload_limit():
    runner = FakeInvestigationService()
    service = ProviderNeutralIngestionService(runner, max_message_bytes=4)
    with pytest.raises(ValueError, match="maximum size"):
        service.ingest_email(tenant_id="tenant-a", raw_eml=b"12345", provider="imap")
    assert runner.calls == []
