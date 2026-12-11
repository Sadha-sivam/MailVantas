# URL pipeline

1. Parse HTTP(S) URLs from the message and canonicalise scheme, host, default port and fragment.
2. Derive the registrable domain using system `libpsl` public-suffix data when available, with a conservative multi-label suffix fallback.
3. Classify common click/redirect hosts, `/e/c/` and redirect paths, UTM-style parameters and base64url JSON path tokens. Token decoding is local-only; only JSON key names are retained in the cluster metadata.
4. Cluster by `(registrable_domain, host, path_pattern)`. Each cluster records a link count and at most three sample URLs.
5. Batch reputation queries by unique registrable domain. External URL/domain intelligence is blocked by default unless `MAILVANTAS_ALLOW_EXTERNAL_URL_INTEL=true`; a blocked lookup is `UNAVAILABLE`, not clean.
6. The existing SSRF-safe URL sandbox receives no more than three sample URLs per cluster. Redirects continue to use `safe_http` protections.
7. Q-03 resolves clean only when every unique destination domain has a successful reputation result and the bounded sample set has completed cleanly. Any malicious reputation or suspicious sandbox result supports Q-03; missing results remain unresolved.

Tracker classification is not a verdict. Allowlisted delivery platforms provide context only; malicious, deceptive-link, lookalike and SSRF evidence takes precedence.
