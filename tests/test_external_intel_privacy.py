from apps.agents.core.tool_registry import ToolRegistry
from packages.schemas.python.models import ToolProposal


def test_external_url_intelligence_is_disabled_by_default(monkeypatch):
    monkeypatch.delenv("MAILVANTAS_ALLOW_EXTERNAL_URL_INTEL", raising=False)
    registry = ToolRegistry()
    result = registry.execute_proposal(
        tenant_id="tenant-privacy-test",
        proposal=ToolProposal(tool_name="ThreatIntelFeeds", parameters={
            "indicator_type": "url", "indicator_value": "https://private.example/path?token=secret"
        }, reasoning="privacy gate test"),
        autonomy_level=3,
    )
    assert result.success and result.executed
    assert result.output["privacy_blocked"] is True
    assert result.output["indicator"] == "[REDACTED]"
