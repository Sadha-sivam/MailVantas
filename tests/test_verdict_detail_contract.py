from apps.agents.core.verdict_engine import EmailVerdict
from apps.agents.investigation_service import ComprehensiveIncidentRecord, _verdict_detail_payload


def test_verdict_detail_payload_preserves_engine_explanation():
    verdict = EmailVerdict(
        coverage={"overall_percent": 60.0, "areas": {"identity": {"status": "PARTIAL", "percent": 0.0}}},
        inconclusive_reasons=[{"code": "COVERAGE_BELOW_THRESHOLD", "message": "Coverage was 60%."}],
        recommended_action="WAIT_FOR_RECHECK",
        recommended_action_reason="A required check did not complete.",
        user_summary="The investigation could not reach a conclusion.",
        skipped_checks=["URL reputation: not configured"],
    )
    payload = _verdict_detail_payload(verdict)
    assert payload["coverage"]["overall_percent"] == 60.0
    assert payload["inconclusive_reasons"][0]["code"] == "COVERAGE_BELOW_THRESHOLD"
    assert payload["recommended_action"] == "WAIT_FOR_RECHECK"
    assert payload["skipped_checks"] == ["URL reputation: not configured"]


def test_incident_record_serializes_verdict_detail():
    payload = {
        "coverage": {"overall_percent": 80.0, "areas": {}},
        "inconclusive_reasons": [],
        "recommended_action": "NO_ACTION_NEEDED",
        "recommended_action_reason": "No further action is indicated by recorded checks.",
        "user_summary": "No threat indicators were found in completed checks.",
        "skipped_checks": [],
    }
    record = ComprehensiveIncidentRecord.model_construct(verdict_detail=payload)
    assert record.model_dump()["verdict_detail"] == payload
