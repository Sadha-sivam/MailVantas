from apps.agents.core.investigation_planner import PlannerDecision
from apps.agents.core.tool_registry import ToolRegistry
from apps.agents.core.verdict_engine import compute_verdict
from apps.agents.graph import SecurityGraph
from apps.sandbox.src.url_sandbox import UrlSandboxRunner


class _RunSandboxOncePlanner:
    def __init__(self):
        self.calls = 0

    def propose_next_action(self, state, available_tools, permissions):
        self.calls += 1
        if self.calls == 1:
            return PlannerDecision(
                action="RUN_TOOL",
                tool_name="url_sandbox_detonation",
                selected_action="RUN_TOOL",
                rationale="Run the URL sandbox for the extracted message URL.",
            )
        return PlannerDecision(
            action="STOP",
            selected_action="STOP",
            rationale="The sandbox evidence has been collected.",
            stop_reason="NO_USEFUL_TOOLS",
        )


def test_graph_preserves_sandbox_credential_features_for_final_verdict(monkeypatch):
    url = "https://purpose-delegation-invite-trustee.trycloudflare.com"
    sandbox_output = {
        "results": [{
            "submitted_url": url,
            "final_destination_url": url + "/login.html",
            "verdict": "CLEAN",
            "risk_score": 30.0,
            "investigation_status": "COMPLETED",
            "credential_risk_indicator": True,
            "page_features": {
                "has_login_form": True,
                "has_password_field": True,
                "impersonated_brand": None,
            },
            "evidence": [
                "Credential submission form present on page.",
                "Password input field detected.",
            ],
            "redirect_chain": [url, url + "/login.html"],
        }],
        "analyzed": 1,
        "truncated": False,
    }

    monkeypatch.setattr(
        UrlSandboxRunner,
        "analyze_many",
        lambda self, urls: sandbox_output,
    )
    graph = SecurityGraph(
        planner=_RunSandboxOncePlanner(),
        tool_registry=ToolRegistry(),
    )
    state = {
        "tenant_id": "test-tenant",
        "incident_id": "credential-false-negative",
        "email_representation": {
            "headers": {"Subject": "free follwers earning"},
            "body": {"text_plain": url, "text_html": ""},
            "urls": [{"url": url}],
            "sender": {"address": "sender@example.test", "domain": "example.test"},
            "recipients": [{"address": "recipient@example.test"}],
        },
        "raw_eml": b"",
        "autonomy_level": 1,
    }

    result = graph._execute_adaptive_investigation(state)
    sandbox_evidence = next(
        evidence for evidence in result["investigation_state"].evidence.values()
        if evidence.evidence_type == "BEHAVIORAL_SANDBOX"
    )
    final_verdict = compute_verdict(result["investigation_state"])

    assert sandbox_evidence.metadata["credential_form_present"] is True
    assert sandbox_evidence.metadata["password_field_present"] is True
    assert sandbox_evidence.metadata["credential_risk_indicator"] is True
    assert final_verdict.verdict == "SUSPICIOUS"
    assert final_verdict.risk_score == 30.0
    assert any(
        factor.evidence_id == sandbox_evidence.id
        and factor.component == "Credential collection form"
        for factor in final_verdict.factors
    )
