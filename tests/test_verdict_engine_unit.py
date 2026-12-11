import pytest

from apps.agents.core.investigation_state import Artifact, Evidence, InvestigationState, Question, ToolExecution
from apps.agents.core.investigation_planner import RuleBasedPlanner
from apps.agents.core.verdict_engine import compute_verdict


def make_state(*evidence):
    state = InvestigationState(
        incident_id="test-incident",
        tenant_id="test-tenant",
    )
    for ev in evidence:
        state.evidence[ev.id] = ev
    return state


def make_evidence(evidence_id, evidence_type, subject, metadata, status="OBSERVED"):
    return Evidence(
        id=evidence_id,
        evidence_type=evidence_type,
        value=evidence_type,
        source="unit-test",
        subject=subject,
        metadata=metadata,
        status=status,
    )


def make_question(question_id, status="UNRESOLVED", priority=1.0):
    return Question(
        id=question_id,
        text="Was the suspicious activity verified?",
        category="URL_ANALYSIS",
        status=status,
        priority=priority,
    )


def test_same_url_findings_do_not_inflate_risk():
    url = "https://example.test/login"

    state = make_state(
        make_evidence(
            "E-URL-1", "DECEPTIVE_LINK", url,
            {"url": url},
        ),
        make_evidence(
            "E-URL-2", "URL_REPUTATION", url,
            {"url": url, "is_malicious": True},
        ),
        make_evidence(
            "E-URL-3", "BEHAVIORAL_SANDBOX", url,
            {"url": url, "verdict": "MALICIOUS"},
        ),
    )

    verdict = compute_verdict(state)

    assert verdict.risk_score <= 45.0
    assert all(f.evidence_id in state.evidence for f in verdict.factors)


def test_unknown_reputation_does_not_add_risk():
    state = make_state(
        make_evidence(
            "E-UNKNOWN-1", "URL_REPUTATION",
            "https://example.test",
            {"is_malicious": None},
            status="UNKNOWN",
        ),
    )

    verdict = compute_verdict(state)

    assert verdict.risk_score == 0.0
    assert verdict.factors == []


def test_unknown_authentication_does_not_add_risk():
    state = make_state(
        make_evidence(
            "E-AUTH-1", "AUTHENTICATION", "message",
            {"result": "UNKNOWN"},
            status="UNKNOWN",
        ),
    )

    verdict = compute_verdict(state)

    assert verdict.risk_score == 0.0
    assert verdict.factors == []


def test_different_urls_are_scored_independently():
    state = make_state(
        make_evidence(
            "E-URL-A", "URL_REPUTATION",
            "https://first.test",
            {"url": "https://first.test", "is_malicious": True},
        ),
        make_evidence(
            "E-URL-B", "URL_REPUTATION",
            "https://second.test",
            {"url": "https://second.test", "is_malicious": True},
        ),
    )

    verdict = compute_verdict(state)

    assert verdict.risk_score == 90.0
    assert len(verdict.factors) == 2


def test_incomplete_investigation_has_low_evidence_sufficiency():
    state = make_state()
    state.is_complete = False
    state.questions["Q-001"] = make_question("Q-001", status="UNRESOLVED")

    verdict = compute_verdict(state)

    assert verdict.evidence_sufficiency == "LOW"


def test_completed_investigation_has_high_evidence_sufficiency():
    state = make_state()
    state.is_complete = True
    state.questions["Q-001"] = make_question("Q-001", status="RESOLVED")
    state.executed_tools.append(
        ToolExecution(tool_name="url_reputation", status="COMPLETED")
    )

    verdict = compute_verdict(state)

    assert verdict.evidence_sufficiency == "HIGH"


def test_timed_out_tool_prevents_high_evidence_sufficiency():
    state = make_state()
    state.is_complete = True
    state.questions["Q-001"] = make_question("Q-001", status="RESOLVED")
    state.executed_tools.append(
        ToolExecution(tool_name="url_reputation", status="TIMEOUT")
    )

    verdict = compute_verdict(state)

    assert verdict.evidence_sufficiency == "LOW"


def test_unresolved_high_impact_contradiction_reduces_sufficiency():
    state = make_state()
    state.is_complete = True
    state.questions["Q-001"] = make_question("Q-001", status="RESOLVED")
    state.add_contradiction(
        description="URL reputation conflicts with sandbox result",
        conflicting_evidence_ids=["E-URL-1", "E-URL-2"],
        impact="HIGH",
    )

    verdict = compute_verdict(state)

    assert verdict.evidence_sufficiency == "LOW"


def test_unresolved_medium_impact_contradiction_limits_sufficiency_to_medium():
    state = make_state()
    state.is_complete = True
    state.questions["Q-001"] = make_question("Q-001", status="RESOLVED")
    state.add_contradiction(
        description="Email sender details conflict with authentication evidence",
        conflicting_evidence_ids=["E-AUTH-1", "E-SENDER-1"],
        impact="MEDIUM",
    )

    verdict = compute_verdict(state)

    assert verdict.evidence_sufficiency == "MEDIUM"


def test_more_risk_factors_do_not_automatically_increase_confidence():
    state_one = make_state(
        make_evidence("E-1", "UNICODE_ANOMALY", "email", {})
    )
    state_many = make_state(
        make_evidence("E-1", "UNICODE_ANOMALY", "email", {}),
        make_evidence("E-2", "ACTIVE_SCRIPT", "email", {}),
        make_evidence("E-3", "DATA_URI", "email", {}),
    )

    verdict_one = compute_verdict(state_one)
    verdict_many = compute_verdict(state_many)

    assert verdict_many.confidence == verdict_one.confidence


def test_common_zero_width_formatting_in_body_is_not_suspicious_by_itself():
    state = make_state(
        make_evidence(
            "E-ZWJ", "UNICODE_ANOMALY", "body",
            {"unicode_details": {"anomaly_type": "ZERO_WIDTH", "location": "BODY: text/html", "codepoints": ["U+200D"]}},
        )
    )
    verdict = compute_verdict(state)
    assert verdict.risk_score == 5.0
    assert verdict.verdict == "INCONCLUSIVE"
    assert verdict.coverage["overall_percent"] < 80
    assert verdict.severity == "LOW"
    assert "not suspicious by itself" in verdict.factors[0].reason


def test_right_to_left_override_remains_a_high_signal_unicode_indicator():
    state = make_state(
        make_evidence(
            "E-RTLO", "UNICODE_ANOMALY", "subject",
            {"unicode_details": {"anomaly_type": "RTLO", "location": "HEADER: Subject", "codepoints": ["U+202E"]}},
        )
    )
    verdict = compute_verdict(state)
    assert verdict.risk_score == 35.0
    assert verdict.verdict == "SUSPICIOUS"
    assert verdict.threat_category == "Obfuscation / Evasion"


def test_unicode_tag_sequence_remains_a_strong_indicator():
    state = make_state(
        make_evidence(
            "E-TAG", "UNICODE_ANOMALY", "body",
            {"unicode_details": {"anomaly_type": "UNICODE_TAG", "location": "BODY: text/plain", "codepoints": ["U+E0001"]}},
        )
    )
    verdict = compute_verdict(state)
    assert verdict.risk_score == 40.0
    assert verdict.verdict == "SUSPICIOUS"


def test_spf_softfail_and_dmarc_fail_are_warning_not_hard_sender_failure():
    state = make_state(
        make_evidence(
            "E-AUTH-WARN", "AUTHENTICATION", "message",
            {"result": "WARNING", "spf": "softfail", "dkim": "pass", "dmarc": "fail"},
        )
    )
    verdict = compute_verdict(state)
    assert verdict.risk_score == 10.0
    assert verdict.verdict != "SUSPICIOUS"
    assert "SPF softfail" in verdict.factors[0].reason
    assert "DMARC fail" in verdict.factors[0].reason


def test_hard_spf_failure_remains_a_suspicious_authentication_signal():
    state = make_state(
        make_evidence(
            "E-AUTH-SPF-FAIL", "AUTHENTICATION", "message",
            {"result": "FAIL", "spf": "fail", "dkim": "pass", "dmarc": "fail"},
        )
    )
    verdict = compute_verdict(state)
    assert verdict.risk_score == 25.0
    assert verdict.verdict == "SUSPICIOUS"


def test_dkim_hard_failure_remains_a_suspicious_authentication_signal():
    state = make_state(
        make_evidence(
            "E-AUTH-DKIM-FAIL", "AUTHENTICATION", "message",
            {"result": "FAIL", "spf": "pass", "dkim": "fail", "dmarc": "pass"},
        )
    )
    verdict = compute_verdict(state)
    assert verdict.risk_score == 20.0
    assert verdict.verdict == "SUSPICIOUS"


def test_temporary_cloudflare_tunnel_url_is_suspicious_not_benign():
    url = "https://purpose-delegation-invite-trustee.trycloudflare.com"
    state = make_state(
        make_evidence(
            "E-TUNNEL", "URL_REPUTATION", url,
            {"url": url, "is_malicious": None, "feeds_succeeded": []},
            status="UNKNOWN",
        ),
    )

    verdict = compute_verdict(state)

    assert verdict.risk_score >= 20.0
    assert verdict.verdict == "SUSPICIOUS"
    assert any(f.component == "Temporary tunnel infrastructure" for f in verdict.factors)
    assert "not proof of malware" in next(
        f.reason for f in verdict.factors
        if f.component == "Temporary tunnel infrastructure"
    )


def test_legitimate_unrelated_domain_is_not_flagged_as_tunnel_infrastructure():
    url = "https://example.com/login"
    state = make_state(
        make_evidence(
            "E-REGULAR", "URL_REPUTATION", url,
            {"url": url, "is_malicious": None},
            status="UNKNOWN",
        ),
    )

    verdict = compute_verdict(state)

    assert verdict.risk_score == 0.0
    assert not any(f.component == "Temporary tunnel infrastructure" for f in verdict.factors)


def test_clean_sandbox_with_credential_indicators_is_not_benign():
    url = "https://purpose-delegation-invite-trustee.trycloudflare.com"
    state = make_state(
        make_evidence(
            "E-SANDBOX-CREDENTIAL", "BEHAVIORAL_SANDBOX", url,
            {
                "url": url,
                "final_destination_url": url + "/login.html",
                "verdict": "CLEAN",
                "risk_score": 30.0,
                "investigation_status": "COMPLETED",
                "credential_form_present": True,
                "password_field_present": True,
                "credential_risk_indicator": True,
                "evidence": [
                    "Credential submission form present on page.",
                    "Password input field detected.",
                ],
            },
        ),
        make_evidence(
            "E-URL-TUNNEL", "URL_REPUTATION", "trycloudflare.com",
            {"url": "trycloudflare.com", "is_malicious": False, "feeds_succeeded": False},
            status="UNKNOWN",
        ),
        make_evidence(
            "E-AUTH-PASS", "AUTHENTICATION", "sender",
            {"result": "PASS", "spf": "pass", "dkim": "pass", "dmarc": "pass"},
        ),
    )
    state.is_complete = True

    verdict = compute_verdict(state)

    assert verdict.verdict == "SUSPICIOUS"
    assert verdict.risk_score == 30.0
    credential_factor = next(f for f in verdict.factors if f.component == "Credential collection form")
    assert credential_factor.evidence_id == "E-SANDBOX-CREDENTIAL"
    assert "password field" in credential_factor.reason
    assert "unestablished destination" in credential_factor.reason


def test_established_login_page_evidence_does_not_add_credential_risk():
    url = "https://accounts.google.com/signin"
    state = make_state(
        make_evidence(
            "E-GOOGLE-LOGIN", "BEHAVIORAL_SANDBOX", url,
            {
                "url": url,
                "verdict": "CLEAN",
                "risk_score": 0.0,
                "investigation_status": "COMPLETED",
                "credential_form_present": True,
                "password_field_present": True,
                "credential_risk_indicator": False,
                "evidence": ["Credential form is hosted on an established login domain; form presence alone is not treated as malicious."],
            },
        ),
    )
    verdict = compute_verdict(state)
    assert verdict.risk_score == 0.0
    assert verdict.verdict == "INCONCLUSIVE"  # link coverage is incomplete, not a positive risk finding
    assert not any(f.component == "Credential collection form" for f in verdict.factors)


def test_password_field_without_credential_pair_is_not_malicious():
    url = "https://unknown-example.test/"
    state = make_state(
        make_evidence(
            "E-PASSWORD-ONLY", "BEHAVIORAL_SANDBOX", url,
            {
                "url": url,
                "verdict": "CLEAN",
                "risk_score": 10.0,
                "investigation_status": "COMPLETED",
                "credential_form_present": False,
                "password_field_present": True,
                "credential_risk_indicator": False,
                "evidence": ["Password input field detected."],
            },
        ),
    )
    verdict = compute_verdict(state)
    assert verdict.verdict != "MALICIOUS"
    assert verdict.risk_score == 0.0


def test_passed_email_authentication_does_not_cancel_suspicious_url():
    url = "https://purpose-delegation-invite-trustee.trycloudflare.com/login.html"
    state = make_state(
        make_evidence(
            "E-AUTH-PASS-URL", "AUTHENTICATION", "sender",
            {"result": "PASS", "spf": "pass", "dkim": "pass", "dmarc": "pass"},
        ),
        make_evidence(
            "E-SANDBOX-PASS-URL", "BEHAVIORAL_SANDBOX", url,
            {
                "url": url,
                "verdict": "CLEAN",
                "risk_score": 30.0,
                "investigation_status": "COMPLETED",
                "credential_risk_indicator": True,
                "credential_form_present": True,
                "password_field_present": True,
                "evidence": [],
            },
        ),
    )
    verdict = compute_verdict(state)
    assert verdict.verdict == "SUSPICIOUS"
    assert verdict.risk_score == 30.0
    assert any(f.evidence_id == "E-SANDBOX-PASS-URL" for f in verdict.factors)


def test_planner_does_not_treat_credential_risk_clean_sandbox_as_contradictory():
    url = "https://purpose-delegation-invite-trustee.trycloudflare.com"
    state = make_state(
        make_evidence(
            "E-SANDBOX-PLANNER", "BEHAVIORAL_SANDBOX", url,
            {
                "url": url,
                "verdict": "CLEAN",
                "investigation_status": "COMPLETED",
                "evidence": [
                    "Credential submission form present on page.",
                    "Password input field detected.",
                ],
            },
        ),
    )
    state.artifacts.append(
        Artifact(artifact_type="URL_STRING", raw_data=url, location="BODY: text/html")
    )

    RuleBasedPlanner()._update_questions_and_hypotheses(state)

    assert state.questions["Q-03"].status == "RESOLVED"
    assert state.hypotheses["H-003"].status == "SUPPORTED"
    assert state.questions["Q-03"].resolution_evidence_id == "E-SANDBOX-PLANNER"


def test_incomplete_url_inspection_never_gets_reassuring_explanation():
    state = make_state(
        make_evidence(
            "E-SANDBOX-INCOMPLETE", "BEHAVIORAL_SANDBOX",
            "https://temporary-check.trycloudflare.com/login",
            {
                "url": "https://temporary-check.trycloudflare.com/login",
                "verdict": "INCONCLUSIVE",
                "investigation_status": "INCONCLUSIVE",
                "evidence": ["DNS resolution failed; page content was not inspected."],
            },
            status="UNKNOWN",
        ),
    )

    verdict = compute_verdict(state)

    assert verdict.title.startswith("Investigation incomplete")
    assert verdict.threat_category == "Investigation Incomplete"
    assert verdict.interaction_required == "VIEW"
    assert "checks did not finish" in verdict.user_summary
    assert "No malicious indicators observed" not in verdict.title
