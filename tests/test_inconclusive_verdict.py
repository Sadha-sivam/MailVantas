from apps.agents.core.investigation_state import InvestigationState, Question
from apps.agents.core.verdict_engine import compute_verdict


def test_unresolved_url_investigation_never_becomes_benign():
    state = InvestigationState(incident_id="INC-TEST", tenant_id="tenant-test", is_complete=True)
    state.questions["Q-03"] = Question(id="Q-03", text="Is URL safe?", category="REPUTATION")
    verdict = compute_verdict(state)
    assert verdict.verdict == "INCONCLUSIVE"
    assert verdict.title.startswith("Investigation incomplete")


def test_completed_investigation_without_recorded_checks_is_not_benign():
    state = InvestigationState(incident_id="INC-TEST", tenant_id="tenant-test", is_complete=True)
    verdict = compute_verdict(state)
    assert verdict.verdict == "INCONCLUSIVE"
    assert verdict.coverage["overall_percent"] < 80
    assert any(reason["code"] == "COVERAGE_BELOW_THRESHOLD" for reason in verdict.inconclusive_reasons)


def test_completed_investigation_with_required_checks_can_be_benign():
    from apps.agents.core.investigation_state import Evidence, ToolExecution
    state = InvestigationState(incident_id="INC-TEST", tenant_id="tenant-test", is_complete=True)
    state.evidence["E-AUTH"] = Evidence(id="E-AUTH", evidence_type="AUTHENTICATION", value="pass",
        source="test", metadata={"result": "PASS", "spf": "pass", "dkim": "pass", "dmarc": "pass"})
    state.evidence["E-HISTORY"] = Evidence(id="E-HISTORY", evidence_type="HISTORICAL_COMMUNICATION",
        value="history checked", source="test", metadata={})
    state.executed_tools.append(ToolExecution(tool_name="UnicodeAnalyzer", status="COMPLETED"))
    verdict = compute_verdict(state)
    assert verdict.verdict == "BENIGN"
    assert verdict.coverage["overall_percent"] == 100
    assert verdict.recommended_action == "NO_ACTION_NEEDED"
