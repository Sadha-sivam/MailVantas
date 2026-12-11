from packages.email_parser.src.url_canonicalizer import canonicalize_url, classify_tracker, registrable_domain
from packages.email_parser.src.url_clusterer import cluster_urls


def test_registrable_domain_uses_public_suffix_semantics():
    assert registrable_domain("mail.example.co.uk") == "example.co.uk"
    assert registrable_domain("a.b.example.com") == "example.com"


def test_canonicalizer_drops_fragment_and_normalises_host():
    result = canonicalize_url("HTTPS://Click.Example.COM:443/e/c/abc?utm_source=x#fragment")
    assert result["url"] == "https://click.example.com/e/c/abc?utm_source=x"
    assert result["registrable_domain"] == "example.com"


def test_tracker_detection_is_static_and_offline():
    result = classify_tracker("https://click.example.com/e/c/eyJjYW1wYWlnbiI6IjEyMyJ9")
    assert result["classification"] == "TRACKING_REDIRECT"
    assert result["decoded_token_json"] is True
    assert result["decoded_token_keys"] == ["campaign"]


def test_unique_url_clusters_group_tokenised_tracking_links():
    urls = [f"https://click.example.com/e/c/{token}?utm_source=news" for token in ("a"*30, "b"*30, "c"*30)]
    clusters = cluster_urls(urls)
    assert len(clusters) == 1
    assert clusters[0]["link_count"] == 3
    assert clusters[0]["classification"] == "TRACKING_REDIRECT"
