from types import SimpleNamespace

from apps.agents.core.context_change import build_context_comparison


def incident(incident_id, sender="billing@example.com", recipient="user@example.net", urls=None, attachments=None,
             sender_display_name=None, reply_to=None):
    evidence = []
    for url in urls or []:
        evidence.append(SimpleNamespace(type="URL_NORMALIZED", value=url, metadata={}))
    for name in attachments or []:
        evidence.append(SimpleNamespace(type="ATTACHMENT_METADATA", value=name, metadata={"filename": name}))
    return SimpleNamespace(
        incident_id=incident_id, source_provider="gmail", sender=sender, recipient=recipient,
        sender_display_name=sender_display_name, reply_to=reply_to,
        evidence_items=evidence, created_at=f"2026-01-0{incident_id[-1]}T00:00:00Z", timestamp="today",
    )


def test_no_history_does_not_assume_sender_is_malicious():
    current = incident("INC-2")
    result = build_context_comparison(current, [current])
    assert result["status"] == "NO_HISTORY"
    assert result["changes"] == []
    assert "No baseline was assumed" in result["message"]


def test_detects_new_link_host_and_attachment_name():
    previous = incident("INC-1", urls=["https://portal.example.com/login"], attachments=["statement.pdf"])
    current = incident("INC-2", urls=["https://secure-pay.example.net/update"], attachments=["payment-details.html"])
    result = build_context_comparison(current, [current, previous])
    kinds = {change["type"] for change in result["changes"]}
    assert result["status"] == "CHANGES_FOUND"
    assert kinds == {"NEW_LINK_DESTINATION", "NEW_ATTACHMENT"}


def test_known_destination_is_not_reported_as_new():
    previous = incident("INC-1", urls=["https://portal.example.com/a"])
    current = incident("INC-2", urls=["https://portal.example.com/b"])
    result = build_context_comparison(current, [current, previous])
    assert not any(change["type"] == "NEW_LINK_DESTINATION" for change in result["changes"])


def test_comparison_is_exact_sender_and_gmail_only():
    previous = incident("INC-1", sender="other@example.com", urls=["https://old.example.com"])
    current = incident("INC-2", urls=["https://new.example.net"])
    result = build_context_comparison(current, [current, previous])
    assert result["status"] == "NO_HISTORY"


def test_future_messages_are_not_used_as_the_baseline():
    current = incident("INC-2", urls=["https://new.example.net"] )
    future = incident("INC-3", urls=["https://new.example.net"] )
    result = build_context_comparison(current, [current, future])
    assert result["status"] == "NO_HISTORY"


def test_detects_new_reply_to_route_and_sender_display_name():
    previous = incident("INC-1", sender_display_name="Accounts Team", reply_to="billing@example.com")
    current = incident("INC-2", sender_display_name="Finance Director", reply_to="payments@attacker.example")
    result = build_context_comparison(current, [current, previous])
    kinds = {change["type"] for change in result["changes"]}
    assert "NEW_DISPLAY_NAME" in kinds
    assert "REPLY_TO_CHANGE" in kinds
    assert any(check["field"] == "Reply-To address" and check["status"] == "NEW" for check in result["checks"])
