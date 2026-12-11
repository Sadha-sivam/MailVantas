from apps.agents.core.interaction_intelligence import extract_request_signals


def test_extracts_payment_credential_and_pressure_cues_without_verdict():
    signals = extract_request_signals({"body": {"text_plain": "URGENT: Pay this invoice immediately. Verify your account with your password."}})
    kinds = {signal["type"] for signal in signals}
    assert kinds == {"PAYMENT_OR_FINANCIAL", "CREDENTIAL_OR_ACCOUNT", "URGENCY_OR_PRESSURE"}
    assert all("interpretation" in signal for signal in signals)


def test_extracts_link_and_attachment_interaction_separately():
    signals = extract_request_signals({
        "body": {"text_plain": "Hello"},
        "urls": [{"url": "https://example.com"}],
        "attachments": [{"filename": "invoice.pdf"}],
    })
    assert {signal["type"] for signal in signals} == {"LINK_INTERACTION", "ATTACHMENT_INTERACTION"}
    assert all("not evidence" in signal.get("interpretation", "").lower() for signal in signals)


def test_html_script_content_is_not_used_for_request_cues():
    signals = extract_request_signals({"body": {"text_html": "<script>enter password now</script><p>Hello there</p>"}})
    assert signals == []


def test_no_cues_returns_empty_list_not_a_safe_verdict():
    assert extract_request_signals({"body": {"text_plain": "Meeting moved to 3 PM."}}) == []
