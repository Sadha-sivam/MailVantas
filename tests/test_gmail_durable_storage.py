from apps.agents.core.durable_storage import DurableStorage


def test_gmail_message_claim_is_unique_and_persisted(tmp_path):
    storage = DurableStorage(str(tmp_path / "mailvantas-test.db"))

    assert storage.claim_gmail_message("tenant-a", "user@example.com", "gmail-id-1") is True
    # A second worker cannot claim a message while the first worker owns it.
    assert storage.claim_gmail_message("tenant-a", "user@example.com", "gmail-id-1") is False
    assert storage.get_gmail_message_status("tenant-a", "user@example.com", "gmail-id-1") == "PENDING"

    storage.finish_gmail_message("tenant-a", "user@example.com", "gmail-id-1", "INGESTED", "INC-1")
    assert storage.claim_gmail_message("tenant-a", "user@example.com", "gmail-id-1") is False
    assert storage.count_gmail_messages("tenant-a", "user@example.com") == 1


def test_failed_gmail_message_can_be_retried(tmp_path):
    storage = DurableStorage(str(tmp_path / "mailvantas-test.db"))
    assert storage.claim_gmail_message("tenant-a", "user@example.com", "gmail-id-2") is True
    storage.fail_gmail_message("tenant-a", "user@example.com", "gmail-id-2")

    assert storage.get_gmail_message_status("tenant-a", "user@example.com", "gmail-id-2") == "FAILED"
    assert storage.claim_gmail_message("tenant-a", "user@example.com", "gmail-id-2") is True
