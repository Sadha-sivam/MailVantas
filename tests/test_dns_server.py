import pytest
from apps.agents.core.mcp_servers.dns_server import handle_spf_dmarc_audit, handle_dns_resolve


@pytest.mark.network
def test_dns_server_handlers():
    # Test SPF/DMARC audit handler
    audit_res = handle_spf_dmarc_audit({"domain": "google.com"})
    assert audit_res["domain"] == "google.com"
    assert "has_spf" in audit_res
    assert "has_dmarc" in audit_res

    # Test DNS resolve handler
    resolve_res = handle_dns_resolve({"domain": "google.com", "type": "A"})
    if resolve_res["status"] == "unavailable":
        pytest.skip("External DNS resolver is unavailable in this test environment")
    assert resolve_res["status"] == "resolved"
    assert len(resolve_res["records"]) > 0



def test_dns_temporary_resolver_failure_is_not_reported_as_nxdomain(monkeypatch):
    import socket

    def fail_lookup(*args, **kwargs):
        raise socket.gaierror(socket.EAI_AGAIN, "temporary resolver failure")

    monkeypatch.setattr(socket, "getaddrinfo", fail_lookup)
    result = handle_dns_resolve({"domain": "example.com", "type": "A"})
    assert result["status"] == "unavailable"
    assert result["records"] == []


def test_dns_name_error_remains_nxdomain(monkeypatch):
    import socket

    def fail_lookup(*args, **kwargs):
        raise socket.gaierror(socket.EAI_NONAME, "name not known")

    monkeypatch.setattr(socket, "getaddrinfo", fail_lookup)
    result = handle_dns_resolve({"domain": "example.invalid", "type": "A"})
    assert result["status"] == "nxdomain"
    assert result["records"] == []
