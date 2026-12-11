"""Cluster URLs by registrable domain, host and normalised path pattern."""
from collections import defaultdict
from .url_canonicalizer import canonicalize_url, classify_tracker


def cluster_urls(urls):
    groups = defaultdict(list)
    for raw in urls:
        item = canonicalize_url(str(raw))
        tracker = classify_tracker(str(raw))
        key = (item.get("registrable_domain", ""), item.get("host", ""), item.get("path_pattern", ""))
        groups[key].append({**item, **tracker, "raw_url": str(raw)})
    result = []
    for (domain, host, pattern), members in sorted(groups.items()):
        result.append({
            "registrable_domain": domain,
            "host": host,
            "path_pattern": pattern,
            "link_count": len(members),
            "classification": "TRACKING_REDIRECT" if any(m["classification"] == "TRACKING_REDIRECT" for m in members) else "LINK",
            "sample_urls": [m["raw_url"] for m in members[:3]],
            "decoded_token_keys": sorted({k for m in members for k in m["decoded_token_keys"]}),
        })
    return result
