from apps.agents.core.investigation_state import Artifact, Evidence, InvestigationState
from apps.agents.core.investigation_planner import RuleBasedPlanner


def _state_with_tracking_urls(count=28):
    state = InvestigationState(incident_id="INC-Q03", tenant_id="tenant-test")
    for i in range(count):
        state.artifacts.append(Artifact(artifact_type="URL_STRING",
            raw_data=f"https://click.example.com/e/c/{i:030d}?utm_source=mail", location="BODY_URL"))
    return state


def _evidence(state, evidence_id, evidence_type, subject, metadata, status="OBSERVED"):
    state.evidence[evidence_id] = Evidence(id=evidence_id, evidence_type=evidence_type,
        value=evidence_type, source="test", subject=subject, metadata=metadata, status=status)


def test_q03_resolves_clean_by_unique_domain_and_three_cluster_samples():
    state = _state_with_tracking_urls()
    _evidence(state, "E-REP", "URL_REPUTATION", "example.com", {
        "indicator_type": "domain", "registrable_domain": "example.com",
        "feeds_succeeded": True, "is_malicious": False,
    })
    for i in range(3):
        url = f"https://click.example.com/e/c/{i:030d}?utm_source=mail"
        _evidence(state, f"E-SB-{i}", "BEHAVIORAL_SANDBOX", url, {
            "verdict": "CLEAN", "investigation_status": "COMPLETED",
        })
    RuleBasedPlanner()._update_questions_and_hypotheses(state)
    assert state.questions["Q-03"].status == "RESOLVED"


def test_q03_detects_one_malicious_domain_among_many_tracking_urls():
    state = _state_with_tracking_urls()
    _evidence(state, "E-REP", "URL_REPUTATION", "example.com", {
        "indicator_type": "domain", "registrable_domain": "example.com",
        "feeds_succeeded": True, "is_malicious": True,
    })
    RuleBasedPlanner()._update_questions_and_hypotheses(state)
    assert state.questions["Q-03"].status == "RESOLVED"
    assert state.hypotheses["H-003"].status == "SUPPORTED"


def test_q03_remains_open_when_reputation_is_unavailable():
    state = _state_with_tracking_urls()
    _evidence(state, "E-REP", "URL_REPUTATION", "example.com", {
        "indicator_type": "domain", "registrable_domain": "example.com",
        "feeds_succeeded": False, "is_malicious": False,
    }, status="UNKNOWN")
    RuleBasedPlanner()._update_questions_and_hypotheses(state)
    assert state.questions["Q-03"].status == "UNRESOLVED"
