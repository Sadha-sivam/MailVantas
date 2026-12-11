# Automated URL and Attachment Investigation

This extension reuses the existing Gmail connector, provider-neutral ingestion service, investigation graph, ToolRegistry, evidence store and VerdictEngine. It does not create a second application.

## Implemented in this codebase

- The graph passes all extracted email URLs to the existing `UrlSandboxRunner` in a bounded batch (up to 50 unique URLs).
- The graph passes all MIME attachments to the existing `AttachmentAnalyzer` in a bounded batch (25 files / 100 MiB aggregate analysis budget).
- PDF `/URI` actions, `/GoTo` actions and JavaScript markers are inspected statically. OpenXML document relationships/XML are inspected for embedded URLs and macro project markers. Archive members, hashes, PE headers, nested extensions, MIME/signature mismatches and script execution primitives are inspected statically.
- URLs extracted from attachments are added back to the same investigation graph as URL artifacts and are included in the URL batch.
- URL inspection normalizes the URL, manually follows HTTP redirects with per-hop destination validation, collects A/AAAA plus optional MX/NS/TXT records, and inspects HTTPS certificates with system trust and hostname validation. Certificate, DNS, IP, ASN/hosting and domain-registration information is not treated as proof of legitimacy. ASN/hosting and RDAP registration are currently reported as unavailable/not configured.
- The existing peer-validated HTTP adapter is retained. Redirects are handled manually; proxy environment variables are ignored. Private, loopback, link-local and metadata destinations remain blocked.
- Optional ClamAV scanning runs only when `clamscan` is installed. Optional YARA scanning runs only when `yara-python` is installed and `MAILVANTAS_YARA_RULES` points to a trusted local rules file. Submitted content is not sent to third-party reputation services by these new analyzers.
- If URL content cannot be retrieved, or an executable/script/macro/PDF-JavaScript item needs dynamic detonation that is not configured, the investigation is recorded as `INCONCLUSIVE`, not `BENIGN`.
- The incident API model now exposes a `verdict` field with `BENIGN`, `SUSPICIOUS`, `MALICIOUS` or `INCONCLUSIVE`.

## Configuration

- Existing external URL reputation lookup is now privacy-gated. It is disabled by default; set `MAILVANTAS_ALLOW_EXTERNAL_URL_INTEL=true` only after approving the provider's data handling and the possibility that URLs (including paths/query strings) are disclosed. No email body or attachment bytes are submitted by this feature.
- Optional ClamAV: install the OS `clamav` package and keep its signatures updated. MailVantas invokes `clamscan` with a timeout and removes the temporary scan file.
- Optional YARA: install `yara-python`, provision a reviewed rules file outside the repository, and set `MAILVANTAS_YARA_RULES` to its absolute path.
- `dnspython` is optional; without it, the scanner records A/AAAA resolution and marks richer MX/NS/TXT collection unavailable.

## Explicitly not yet implemented / production prerequisites

- No dynamic attachment detonation backend is wired into this repository. PE, script, macro-enabled and PDF-JavaScript files therefore remain `INCONCLUSIVE` after static analysis unless a future isolated detonation integration is added. Do not run them on the API host.
- No disposable Playwright browser worker is integrated. Current website inspection is bounded static HTTP/HTML inspection only; it does not execute page JavaScript or inspect a full browser DOM.
- ASN/hosting-provider and RDAP domain-registration lookups are not integrated. These require a configured provider/data source and privacy review.
- Historical note: this document describes the scope of an earlier artifact-investigation change. The current Gmail connector now supports a bounded Primary latest-100 initial import, durable Gmail History API cursor synchronization and a backend reconciliation polling worker. Gmail Pub/Sub watch setup/renewal, a distributed durable background job queue and progressive result delivery remain unimplemented; see `GMAIL_CONNECTOR_SETUP.md` and `PROJECT_STATUS.md` for current behavior.
- For production, run URL fetch workers in a separately isolated network namespace/container or microVM with deny-by-default egress, no route to internal networks, metadata endpoints, databases or control plane. The Python peer check is defense-in-depth, not a replacement for infrastructure-level egress policy.
- Dynamic browser/file sandboxes should be disposable, non-privileged, resource-limited, read-only where possible, credential-free, and destroyed after evidence collection.

## Privacy

The added URL and file analyzers do not submit email bodies or attachments to external intelligence APIs. Existing URL reputation feeds are disabled by default through `MAILVANTAS_ALLOW_EXTERNAL_URL_INTEL=false`; enabling them may disclose the indicator URL, including path/query data, and requires an explicit privacy review. Any future VirusTotal, Web Risk or other provider must be separately enabled, documented and configured with privacy controls.
