import ipaddress
import os
import socket
import sys
import tempfile

import pytest

repo_root = os.path.abspath(os.path.dirname(__file__))
if repo_root not in sys.path:
    sys.path.insert(0, repo_root)

# Test environment. Must be set before any application module creates its singletons.
os.environ["MAILVANTAS_ENV"] = "test"
os.environ["ENVIRONMENT"] = "test"
os.environ.setdefault("MAILVANTAS_AUTH_SECRET", "test-only-jwt-secret-not-for-production-0123456789")
os.environ.setdefault("MAILVANTAS_APPROVAL_HMAC_SECRET", "test-only-approval-secret-not-for-production-0123")
os.environ["MAILVANTAS_DB_PATH"] = os.path.join(tempfile.mkdtemp(prefix="fishingmails-test-"), "test.db")
# The OpenRouter key is kept only when live LLM tests are explicitly selected (-m llm_live).
_KEEP_LLM_KEY = "llm_live" in " ".join(sys.argv)
for var in ("OPENROUTER_API_KEY", "URLHAUS_AUTH_KEY", "MAIL_GATEWAY_URL", "M365_GRAPH_ENDPOINT", "IDP_API_URL",
            "ACTIVE_DIRECTORY_URL", "MAILBOX_SEARCH_URL", "SOC_TICKET_WEBHOOK_URL"):
    if not (var == "OPENROUTER_API_KEY" and _KEEP_LLM_KEY):
        os.environ.pop(var, None)

_real_connect = socket.socket.connect
_real_getaddrinfo = socket.getaddrinfo


def _is_loopback(host) -> bool:
    if host in ("localhost",):
        return True
    try:
        return ipaddress.ip_address(str(host).split("%")[0]).is_loopback
    except ValueError:
        return False


def pytest_configure(config):
    config.addinivalue_line("markers", "network: test needs real outbound network access")
    config.addinivalue_line("markers", "llm_live: real OpenRouter calls; needs OPENROUTER_API_KEY (free models only)")


def _guarded_connect(sock, address):
    host = address[0] if isinstance(address, tuple) else address
    if not _is_loopback(host):
        raise OSError(f"External network disabled in tests (attempted {host})")
    return _real_connect(sock, address)


def _guarded_getaddrinfo(host, *args, **kwargs):
    if host is None or _is_loopback(host):
        return _real_getaddrinfo(host, *args, **kwargs)
    try:
        ipaddress.ip_address(str(host).strip("[]"))
        return _real_getaddrinfo(host, *args, **kwargs)
    except ValueError:
        raise socket.gaierror(socket.EAI_NONAME, f"DNS disabled in tests ({host})")


_real_sendto = socket.socket.sendto


def _guarded_sendto(sock, data, *args):
    address = args[-1]
    if not _is_loopback(address[0] if isinstance(address, tuple) else address):
        raise OSError(f"External network disabled in tests (UDP to {address})")
    return _real_sendto(sock, data, *args)


# Offline for the whole session (including module/session-scoped fixtures).
socket.socket.connect = _guarded_connect
socket.socket.sendto = _guarded_sendto
socket.getaddrinfo = _guarded_getaddrinfo


@pytest.fixture(autouse=True)
def _network_opt_in(request):
    """Tests marked @pytest.mark.network temporarily get real sockets and DNS."""
    if not request.node.get_closest_marker("network"):
        yield
        return
    socket.socket.connect = _real_connect
    socket.socket.sendto = _real_sendto
    socket.getaddrinfo = _real_getaddrinfo
    try:
        yield
    finally:
        socket.socket.connect = _guarded_connect
        socket.socket.sendto = _guarded_sendto
        socket.getaddrinfo = _guarded_getaddrinfo


@pytest.fixture(autouse=True)
def _isolate_environment():
    """Restore os.environ after every test so configuration cannot leak between tests."""
    snapshot = dict(os.environ)
    yield
    os.environ.clear()
    os.environ.update(snapshot)
