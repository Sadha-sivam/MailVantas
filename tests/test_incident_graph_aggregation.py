from types import SimpleNamespace
from apps.agents.core.incident_graph import build_incident_graph


def _evidence(eid, kind, url, metadata=None):
    return SimpleNamespace(evidence_id=eid, type=kind, value=url, metadata={"url": url, **(metadata or {})})


def test_graph_collapses_many_tracking_urls_to_one_domain_node():
    urls = [f"https://click.moengage.com/e/c/{i:030d}?campaign={i}" for i in range(28)]
    incident = SimpleNamespace(incident_id="INC-GRAPH", sender="news@unstop.news",
        recipient="person@example.net", subject="Weekly update", verdict="BENIGN",
        evidence_items=[_evidence(f"E-{i}", "URL_NORMALIZED", url) for i, url in enumerate(urls)])
    graph = build_incident_graph(incident)
    domains = [node for node in graph["nodes"] if node["type"] == "domain"]
    assert len(domains) == 1
    assert domains[0]["link_count"] == 28
    assert domains[0]["risk"] == "green"
    assert len(domains[0]["sample_urls"]) <= 3
    assert not any(edge["source"] == domains[0]["id"] and edge["target"] == "recipient" for edge in graph["edges"])


def test_graph_marks_deceptive_domain_red_and_highlights_edge():
    url = "https://login-paypa1.example/login"
    incident = SimpleNamespace(incident_id="INC-RED", sender="billing@paypal.com",
        recipient="person@example.net", subject="Invoice", verdict="SUSPICIOUS",
        evidence_items=[_evidence("E-1", "URL_NORMALIZED", url),
                        _evidence("E-2", "DECEPTIVE_LINK", url, {"is_mismatched": True})])
    graph = build_incident_graph(incident)
    node = next(n for n in graph["nodes"] if n["type"] == "domain")
    edge = next(e for e in graph["edges"] if e["target"] == node["id"])
    assert node["risk"] == "red"
    assert edge["risk"] == "red"
    assert edge["width"] == 4


def test_graph_caps_domains_and_adds_more_node():
    urls = [f"https://sub{i}.example{i}.com/path" for i in range(15)]
    incident = SimpleNamespace(incident_id="INC-CAP", sender="sender@example.org",
        recipient="person@example.net", subject="Many links", verdict="INCONCLUSIVE",
        evidence_items=[_evidence(f"E-{i}", "URL_NORMALIZED", url) for i, url in enumerate(urls)])
    graph = build_incident_graph(incident)
    assert len([n for n in graph["nodes"] if n["type"] == "domain"]) == 12
    more = next(n for n in graph["nodes"] if n["type"] == "more")
    assert more["hidden_count"] == 3
