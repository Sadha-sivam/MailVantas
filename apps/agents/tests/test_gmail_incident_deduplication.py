from types import SimpleNamespace

from apps.agents.investigation_service import deduplicate_gmail_incidents


def record(incident_id, *, provider="gmail", mailbox="analyst@example.com", message_id="msg-1",
           evidence=0, decisions=0, tools=0, updated="2026-12-01T10:00:00+00:00"):
    return SimpleNamespace(
        incident_id=incident_id, source_provider=provider, source_mailbox_id=mailbox,
        source_message_id=message_id, evidence_items=[{}] * evidence,
        decision_trace=[{}] * decisions, tool_executions=[{}] * tools, events=[],
        claim_evidence_items=[], evidence_summary=[], attack_chain=[],
        updated_at=updated, created_at=updated,
    )


def test_gmail_duplicate_message_ids_keep_best_supported_record_without_mutating_input():
    weaker = record("INC-WEAK", evidence=1)
    stronger = record("INC-STRONG", evidence=2, decisions=1)
    other = record("INC-OTHER", message_id="msg-2")

    result = deduplicate_gmail_incidents([weaker, stronger, other])

    assert [item.incident_id for item in result] == ["INC-STRONG", "INC-OTHER"]
    assert weaker.incident_id == "INC-WEAK"  # historical record remains untouched


def test_gmail_message_ids_are_scoped_to_mailbox():
    first = record("INC-A", mailbox="one@example.com", message_id="same-id")
    second = record("INC-B", mailbox="two@example.com", message_id="same-id")

    result = deduplicate_gmail_incidents([first, second])

    assert [item.incident_id for item in result] == ["INC-A", "INC-B"]


def test_non_gmail_and_gmail_records_without_message_ids_are_preserved():
    manual = record("INC-MANUAL", provider="manual", message_id="manual-id")
    legacy = record("INC-LEGACY", message_id=None)

    result = deduplicate_gmail_incidents([manual, legacy])

    assert [item.incident_id for item in result] == ["INC-MANUAL", "INC-LEGACY"]


def test_manual_reanalysis_becomes_visible_representative_without_deleting_history():
    original = record("INC-ORIGINAL", evidence=8, updated="2026-12-01T10:00:00+00:00")
    rerun = record("INC-RERUN", evidence=2, updated="2026-12-03T10:00:00+00:00")
    rerun.ingestion_source = "manual_reanalysis"

    result = deduplicate_gmail_incidents([original, rerun])

    assert [item.incident_id for item in result] == ["INC-RERUN"]
    assert original.incident_id == "INC-ORIGINAL"
