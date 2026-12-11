from apps.agents.investigation_service import _parse_email_date


def test_parse_email_date_preserves_rfc5322_timestamp():
    parsed = _parse_email_date("Sat, 28 Nov 2026 14:30:00 +0530")
    assert parsed == "2026-11-28T14:30:00+05:30"


def test_parse_email_date_returns_none_for_missing_or_invalid_header():
    assert _parse_email_date(None) is None
    assert _parse_email_date("") is None
    assert _parse_email_date("not a valid date header") is None


def test_legacy_incident_record_defaults_email_date_to_none():
    from apps.agents.investigation_service import ComprehensiveIncidentRecord

    record = ComprehensiveIncidentRecord(
        incident_id="INC-LEGACY1",
        tenant_id="tenant-test",
        title="Legacy incident",
        severity="LOW",
        overall_risk_score=0,
        confidence=0.5,
        target_identity="recipient@example.com",
        mail_platform="gmail",
        exposure_status="UNKNOWN",
        interaction_required="NONE",
    )
    assert record.email_date is None
