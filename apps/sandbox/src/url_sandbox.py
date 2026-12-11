"""
UrlSandboxRunner: Dedicated Inbuilt URL & Malicious Link Behavioral Detonation Engine.
Analyzes arbitrary links, traces multi-hop redirects, captures DOM login forms,
detects credential harvesting and brand impersonation, and enforces strict SSRF network guards.
"""

import uuid
import re
import urllib.parse
import logging
import socket
import ssl
import ipaddress
import hashlib
from difflib import SequenceMatcher
from typing import Dict, Any, List, Optional, Tuple

from apps.sandbox.src.models import UrlSandboxReport, UrlPageFeatures
from apps.sandbox.src.network_guard import NetworkGuard
from packages.email_parser.src.url_normalizer import URLNormalizer

logger = logging.getLogger("UrlSandboxRunner")


class UrlSandboxRunner:
    """
    Dedicated behavioral detonation and threat analysis engine for links and URLs.
    """

    SHORTENER_DOMAINS = [
        "bit.ly", "tinyurl.com", "t.co", "ow.ly", "is.gd",
        "buff.ly", "adf.ly", "goo.gl", "rebrand.ly", "cutt.ly"
    ]

    BRAND_KEYWORD_MAP = {
        "Microsoft": ["microsoft", "office 365", "office365", "outlook", "sharepoint", "onedrive"],
        "Google": ["google", "gmail"],
        "Okta": ["okta"],
        "PayPal": ["paypal"],
        "Apple": ["apple id", "icloud"],
        "DocuSign": ["docusign"],
    }

    # Established authentication providers whose own login forms are expected.
    # This is a narrow allow-list, not a claim that every page on these domains
    # is safe; other evidence (impersonation, redirects, scripts, etc.) still applies.
    ESTABLISHED_LOGIN_DOMAINS = (
        "accounts.google.com", "login.microsoftonline.com", "login.live.com",
        "github.com", "id.atlassian.com", "slack.com", "www.dropbox.com",
        "zoom.us", "appleid.apple.com", "www.paypal.com",
    )

    # Registrable domains legitimately operated by each brand
    BRAND_DOMAINS = {
        "Microsoft": ["microsoft.com", "microsoftonline.com", "live.com", "office.com", "outlook.com", "sharepoint.com", "onedrive.com", "office365.com"],
        "Google": ["google.com", "gmail.com", "googleusercontent.com"],
        "Okta": ["okta.com", "oktapreview.com"],
        "PayPal": ["paypal.com"],
        "Apple": ["apple.com", "icloud.com"],
        "DocuSign": ["docusign.com", "docusign.net"],
    }

    def __init__(self):
        self.network_guard = NetworkGuard()

    @staticmethod
    def _is_dns_failure(reason: Optional[str]) -> bool:
        return bool(reason and "DNS resolution failed" in reason)

    @staticmethod
    def _inspect_inline_javascript_dom(html: str) -> Tuple[str, str, str]:
        """Run inline page scripts in a network-denied browser, if Playwright is installed.

        This deliberately does not navigate to the submitted URL, load external scripts,
        submit forms, or permit any browser network request. It can reveal DOM elements
        created by inline JavaScript, but is not a full remote-browser detonation.
        """
        try:
            from playwright.sync_api import sync_playwright  # type: ignore
        except Exception:
            return html, "BROWSER_RUNTIME_UNAVAILABLE", "LIVE_STATIC_FETCH"

        try:
            with sync_playwright() as playwright:
                browser = playwright.chromium.launch(headless=True)
                context = browser.new_context(
                    java_script_enabled=True, accept_downloads=False,
                    service_workers="block",
                )
                page = context.new_page()
                page.route("**/*", lambda route: route.abort())
                page.add_init_script(
                    """(() => {
                      document.addEventListener('submit', event => event.preventDefault(), true);
                      document.addEventListener('click', event => {
                        const submit = event.target && event.target.closest && event.target.closest('button[type=submit],input[type=submit]');
                        if (submit) event.preventDefault();
                      }, true);
                    })();"""
                )
                page.set_content(html[:100000], wait_until="domcontentloaded", timeout=4000)
                page.wait_for_timeout(250)
                rendered = page.content()[:100000]
                context.close()
                browser.close()
            return rendered, "AVAILABLE_NETWORK_DISABLED", "PLAYWRIGHT_INLINE_JS_DOM"
        except Exception as exc:
            logger.info("Optional browser DOM inspection unavailable: %s", str(exc)[:200])
            return html, "BROWSER_RUNTIME_FAILED", "LIVE_STATIC_FETCH"

    def analyze_many(self, urls: List[str]) -> Dict[str, Any]:
        """Analyze every distinct URL, with a hard cap to bound per-email work."""
        unique = list(dict.fromkeys(str(value) for value in urls if value))
        results = []
        for value in unique[:50]:
            try:
                results.append(self.analyze_url(value).model_dump())
            except Exception as exc:
                results.append({"submitted_url": value, "final_destination_url": value,
                                "verdict": "INCONCLUSIVE", "investigation_status": "INCONCLUSIVE",
                                "risk_score": 0.0, "evidence": [f"URL investigation failed: {str(exc)[:300]}"]})
        return {"results": results, "analyzed": len(results), "truncated": len(unique) > 50}

    def _collect_network_metadata(self, hostname: str, scheme: str) -> Dict[str, Any]:
        """Collect minimal DNS/TLS facts. Never follows redirects or trusts DNS without peer checks."""
        result: Dict[str, Any] = {"resolved_ips": [], "dns_records": {}, "tls_certificate": {}}
        try:
            infos = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
            ips = sorted({info[4][0].split("%")[0] for info in infos})
            public_ips = []
            for value in ips:
                addr = ipaddress.ip_address(value)
                if not addr.is_global:
                    result["dns_records"]["blocked"] = [f"Non-public DNS answer blocked: {value}"]
                    continue
                public_ips.append(value)
            result["resolved_ips"] = public_ips
            if public_ips:
                result["dns_records"]["A_AAAA"] = public_ips
        except Exception as exc:
            result["dns_records"]["resolution_error"] = [str(exc)[:200]]

        # Optional richer DNS record collection when dnspython is installed.
        try:
            import dns.resolver  # type: ignore
            for record_type in ("MX", "NS", "TXT"):
                try:
                    answers = dns.resolver.resolve(hostname, record_type, lifetime=2.0)
                    result["dns_records"][record_type] = [str(answer)[:500] for answer in answers][:20]
                except Exception:
                    result["dns_records"][record_type] = []
        except ImportError:
            result["dns_records"]["additional_records"] = ["dnspython not installed; MX/NS/TXT lookup unavailable"]

        if scheme == "https" and result["resolved_ips"]:
            raw_sock = None
            tls_sock = None
            try:
                context = ssl.create_default_context()
                raw_sock = socket.create_connection((hostname, 443), timeout=3.0)
                peer = ipaddress.ip_address(raw_sock.getpeername()[0].split("%")[0])
                if not peer.is_global:
                    raise OSError(f"TLS peer is not globally routable: {peer}")
                tls_sock = context.wrap_socket(raw_sock, server_hostname=hostname)
                cert = tls_sock.getpeercert()
                cert_der = tls_sock.getpeercert(binary_form=True) or b""
                result["tls_certificate"] = {
                    "hostname_valid": True,
                    "subject": cert.get("subject", []),
                    "issuer": cert.get("issuer", []),
                    "not_before": cert.get("notBefore"),
                    "not_after": cert.get("notAfter"),
                    "san": [value for kind, value in cert.get("subjectAltName", []) if kind == "DNS"][:50],
                    "sha256_fingerprint": hashlib.sha256(cert_der).hexdigest() if cert_der else None,
                    "validation": "SYSTEM_TRUST_AND_HOSTNAME_VALIDATED"
                }
            except Exception as exc:
                result["tls_certificate"] = {"hostname_valid": False, "validation": "FAILED_OR_UNAVAILABLE",
                                              "error": str(exc)[:300]}
            finally:
                try:
                    if tls_sock:
                        tls_sock.close()
                    elif raw_sock:
                        raw_sock.close()
                except Exception:
                    pass
        return result

    def analyze_url(
        self,
        url: str,
        simulated_landing_html: Optional[str] = None,
        simulated_redirects: Optional[List[str]] = None
    ) -> UrlSandboxReport:
        """
        Detonates and evaluates any standalone link or URL.
        """
        scan_id = f"url-{uuid.uuid4().hex[:8]}"
        normalized = URLNormalizer.normalize(url)
        url = normalized.normalized_url
        parsed = urllib.parse.urlparse(url)
        domain = (parsed.hostname or "").lower().strip("[]")

        evidence: List[str] = [f"Original URL normalized to: {url}"]
        risk_score = 0.0
        network_metadata: Dict[str, Any] = {"resolved_ips": [], "dns_records": {}, "tls_certificate": {}}
        network_hops: List[Dict[str, Any]] = []
        fetch_completed = simulated_landing_html is not None
        http_status = None

        if parsed.scheme.lower() not in ("http", "https") or not domain:
            return UrlSandboxReport(scan_id=scan_id, submitted_url=normalized.original_url,
                                    final_destination_url=url, verdict="INCONCLUSIVE", risk_score=0.0,
                                    investigation_status="INCONCLUSIVE",
                                    evidence=evidence + ["Only valid HTTP/HTTPS URLs with a hostname can be investigated."])

        # 1. Network Boundary & SSRF Evaluation
        is_allowed, block_reason, is_ssrf = self.network_guard.evaluate_destination(url, resolve=False)
        if not is_allowed:
            evidence.append(f"NetworkGuard blocked target: {block_reason}")
            return UrlSandboxReport(
                scan_id=scan_id,
                submitted_url=url,
                final_destination_url=url,
                network_guard_blocked=True,
                blocked_reason=block_reason,
                verdict="BLOCKED_SSRF" if is_ssrf else "MALICIOUS",
                threat_category="SSRF_PROBE" if is_ssrf else "NETWORK_VIOLATION",
                risk_score=95.0 if is_ssrf else 80.0,
                evidence=evidence
            )

        # 2. Domain Level Heuristics
        # IP-based URL check
        is_ip = bool(re.match(r"^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$", domain))
        if is_ip:
            risk_score += 35.0
            evidence.append(f"Direct IP-based destination host: {domain}")

        # Punycode / IDN Homograph check
        is_puny = "xn--" in domain
        if is_puny:
            risk_score += 40.0
            evidence.append(f"Punycode/IDN internationalized domain detected (potential homograph impersonation): {domain}")

        # Public temporary tunnels are dual-use infrastructure. Treat them as
        # a review signal, never as proof of phishing on their own.
        tunnel_suffixes = (
            "trycloudflare.com", "ngrok-free.app", "ngrok.io",
            "ngrok.app", "loca.lt", "serveo.net", "localtunnel.me",
        )
        is_temporary_tunnel = any(domain == suffix or domain.endswith("." + suffix)
                                  for suffix in tunnel_suffixes)
        if is_temporary_tunnel:
            risk_score += 15.0
            evidence.append("Destination uses temporary public-tunnel infrastructure; this is dual-use hosting and requires review, not proof of phishing.")

        # URL Shortener check
        is_shortener = any(domain == s or domain.endswith("." + s) for s in self.SHORTENER_DOMAINS)
        if is_shortener:
            risk_score += 15.0
            evidence.append("Obfuscated via URL shortener service.")

        # Suspicious TLD / extension check
        if any(domain.endswith(tld) for tld in [".ru", ".xyz", ".top", ".buzz", ".work", ".click", ".fit"]):
            risk_score += 20.0
            evidence.append(f"High-risk top-level domain observed: {domain}")

        typosquatted_brand = None
        host_label = domain.split(".")[-2] if len(domain.split(".")) >= 2 else domain
        for brand, official_domains in self.BRAND_DOMAINS.items():
            for official in official_domains:
                official_label = official.split(".")[0]
                similarity = SequenceMatcher(None, host_label, official_label).ratio()
                if host_label != official_label and similarity >= 0.84:
                    typosquatted_brand = brand
                    risk_score += 40.0
                    evidence.append(f"Possible {brand} typosquatting: host label '{host_label}' resembles '{official_label}'.")
                    break
            if typosquatted_brand:
                break

        # 3. Trace Redirects
        redirect_chain = simulated_redirects or [url]
        for hop in redirect_chain:
            hop_allowed, hop_reason, hop_ssrf = self.network_guard.evaluate_destination(hop, resolve=simulated_landing_html is None and simulated_redirects is None)
            if not hop_allowed:
                dns_failure = self._is_dns_failure(hop_reason)
                evidence.append(("Destination could not be inspected: " if dns_failure else
                                f"NetworkGuard blocked redirect hop '{hop}': ") + str(hop_reason))
                return UrlSandboxReport(
                    scan_id=scan_id, submitted_url=url, final_destination_url=hop,
                    network_guard_blocked=bool(hop_ssrf), blocked_reason=hop_reason,
                    verdict="INCONCLUSIVE" if dns_failure else ("BLOCKED_SSRF" if hop_ssrf else "MALICIOUS"),
                    threat_category="INVESTIGATION_INCOMPLETE" if dns_failure else ("SSRF_PROBE" if hop_ssrf else "NETWORK_VIOLATION"),
                    risk_score=round(min(risk_score, 100.0), 1) if dns_failure else (95.0 if hop_ssrf else 80.0),
                    investigation_status="INCONCLUSIVE" if dns_failure else "BLOCKED",
                    evidence=evidence, resolved_ips=network_metadata.get("resolved_ips", []),
                    dns_records={"resolution_error": [str(hop_reason)]} if dns_failure else {}
                )

        final_destination = redirect_chain[-1]
        if len(redirect_chain) > 1:
            evidence.append(f"Multi-hop redirect chain detected ({len(redirect_chain)} hops) ending at {final_destination}")
            final_domain = urllib.parse.urlparse(final_destination).hostname or ""
            if final_domain != domain:
                risk_score += 25.0
                evidence.append(f"Cross-domain redirect from '{domain}' to '{final_domain}'")

        # 3b. Collect passive DNS and TLS intelligence for the final host. No browser is run.
        if simulated_landing_html is None and simulated_redirects is None:
            network_metadata = self._collect_network_metadata(domain, parsed.scheme.lower())
            network_hops.append({"domain": domain, **network_metadata})
            if network_metadata.get("resolved_ips"):
                evidence.append("Resolved public IP addresses: " + ", ".join(network_metadata["resolved_ips"]))
            else:
                evidence.append("DNS address resolution could not be completed; investigation remains incomplete.")
            if network_metadata.get("tls_certificate"):
                cert = network_metadata["tls_certificate"]
                evidence.append("TLS certificate inspected; hostname validation: " + str(cert.get("hostname_valid", False)))
            if network_metadata.get("dns_records"):
                evidence.append("DNS record types collected: " + ", ".join(sorted(network_metadata["dns_records"].keys())))

        # 4. Fetch and Analyze Page Content & DOM Features
        html = simulated_landing_html
        execution_mode = "STATIC_FIXTURE_ANALYSIS" if simulated_landing_html is not None else "LIVE_STATIC_FETCH"
        
        # If no simulated landing HTML is provided, attempt live fetch if destination is safe
        if html is None:
            from apps.sandbox.src.safe_http import guarded_session
            try:
                session = guarded_session()
                current_url = final_destination
                redirect_count = 0
                max_redirects = 10
                resp = None
                while True:
                    hop_allowed, hop_reason, hop_ssrf = self.network_guard.evaluate_destination(current_url, resolve=True)
                    if not hop_allowed:
                        dns_failure = self._is_dns_failure(hop_reason)
                        evidence.append(("Destination could not be inspected: " if dns_failure else
                                        f"NetworkGuard blocked URL hop '{current_url}': ") + str(hop_reason))
                        return UrlSandboxReport(
                            scan_id=scan_id, submitted_url=normalized.original_url,
                            final_destination_url=current_url, redirect_chain=redirect_chain,
                            network_guard_blocked=bool(hop_ssrf), blocked_reason=hop_reason,
                            verdict="INCONCLUSIVE" if dns_failure else ("BLOCKED_SSRF" if hop_ssrf else "MALICIOUS"),
                            threat_category="INVESTIGATION_INCOMPLETE" if dns_failure else ("SSRF_PROBE" if hop_ssrf else "NETWORK_VIOLATION"),
                            risk_score=round(min(risk_score, 100.0), 1) if dns_failure else (95.0 if hop_ssrf else risk_score),
                            investigation_status="INCONCLUSIVE" if dns_failure else "BLOCKED",
                            evidence=evidence, resolved_ips=network_metadata.get("resolved_ips", []),
                            dns_records={"resolution_error": [str(hop_reason)]} if dns_failure else network_metadata.get("dns_records", {}),
                            tls_certificate=network_metadata.get("tls_certificate", {}), network_hops=network_hops
                        )
                    resp = session.get(
                        current_url, timeout=(3.0, 5.0),
                        headers={"User-Agent": "MailVantas-URL-Analyzer/1.0"},
                        allow_redirects=False, stream=True
                    )
                    if resp.is_redirect or resp.is_permanent_redirect:
                        location = resp.headers.get("Location")
                        resp.close()
                        if not location:
                            evidence.append("Redirect response did not include a Location header.")
                            break
                        if redirect_count >= max_redirects:
                            evidence.append(f"Redirect limit exceeded ({max_redirects} hops).")
                            break
                        requested_next_url = urllib.parse.urljoin(current_url, location)
                        next_norm = URLNormalizer.normalize(requested_next_url)
                        next_url = next_norm.normalized_url
                        next_parsed = urllib.parse.urlparse(next_url)
                        if next_parsed.scheme.lower() not in ("http", "https") or not next_parsed.hostname:
                            evidence.append("Redirect attempted a non-HTTP(S) or malformed destination; blocked.")
                            break
                        hop_allowed, hop_reason, hop_ssrf = self.network_guard.evaluate_destination(next_url, resolve=True)
                        if not hop_allowed:
                            dns_failure = self._is_dns_failure(hop_reason)
                            evidence.append(("Redirect destination could not be inspected: " if dns_failure else
                                            f"NetworkGuard blocked dynamic redirect hop '{requested_next_url}': ") + str(hop_reason))
                            return UrlSandboxReport(
                                scan_id=scan_id, submitted_url=normalized.original_url,
                                final_destination_url=next_url, redirect_chain=redirect_chain + [next_url],
                                network_guard_blocked=bool(hop_ssrf), blocked_reason=hop_reason,
                                verdict="INCONCLUSIVE" if dns_failure else ("BLOCKED_SSRF" if hop_ssrf else "MALICIOUS"),
                                threat_category="INVESTIGATION_INCOMPLETE" if dns_failure else ("SSRF_PROBE" if hop_ssrf else "NETWORK_VIOLATION"),
                                risk_score=round(min(risk_score, 100.0), 1) if dns_failure else (95.0 if hop_ssrf else risk_score),
                                investigation_status="INCONCLUSIVE" if dns_failure else "BLOCKED",
                                evidence=evidence, resolved_ips=network_metadata.get("resolved_ips", []),
                                dns_records={"resolution_error": [str(hop_reason)]} if dns_failure else network_metadata.get("dns_records", {}),
                                tls_certificate=network_metadata.get("tls_certificate", {}), network_hops=network_hops
                            )
                        current_url = next_url
                        redirect_chain.append(current_url)
                        next_host = next_parsed.hostname or ""
                        next_metadata = self._collect_network_metadata(next_host, next_parsed.scheme.lower())
                        network_hops.append({"domain": next_host, **next_metadata})
                        redirect_count += 1
                        continue
                    break

                final_destination = current_url
                if resp is not None:
                    http_status = resp.status_code
                    content_type = resp.headers.get("Content-Type", "").lower()
                    if resp.status_code == 200 and ("text/html" in content_type or not content_type):
                        chunks = []
                        total = 0
                        for chunk in resp.iter_content(chunk_size=8192):
                            if not chunk:
                                continue
                            total += len(chunk)
                            chunks.append(chunk)
                            if total >= 100000:
                                break
                        html = b"".join(chunks)[:100000].decode(resp.encoding or "utf-8", errors="replace")
                        fetch_completed = True
                        evidence.append(f"Retrieved live landing page ({len(html)} bytes, HTTP 200).")
                    else:
                        evidence.append(f"HTTP fetch returned status {resp.status_code} and content type '{content_type or 'unknown'}'.")
                        html = ""
                    resp.close()
                else:
                    html = ""
            except Exception as net_err:
                if "Blocked connection to non-public address" in str(net_err):
                    evidence.append(f"Connection refused by SSRF guard: {net_err}")
                    return UrlSandboxReport(
                        scan_id=scan_id, submitted_url=normalized.original_url,
                        final_destination_url=current_url, redirect_chain=redirect_chain,
                        network_guard_blocked=True, blocked_reason="Destination resolved to a non-public address at connect time",
                        verdict="BLOCKED_SSRF", threat_category="SSRF_PROBE", risk_score=95.0,
                        investigation_status="BLOCKED", evidence=evidence,
                        resolved_ips=network_metadata.get("resolved_ips", []),
                        dns_records=network_metadata.get("dns_records", {}),
                        tls_certificate=network_metadata.get("tls_certificate", {}), network_hops=network_hops
                    )
                evidence.append(f"Static HTTP fetch failed: {str(net_err)[:300]}")
                html = ""
            finally:
                try:
                    session.close()
                except Exception:
                    pass

        html = html or ""
        browser_runtime_status = "BROWSER_RUNTIME_UNAVAILABLE"
        if html and simulated_landing_html is None:
            html, browser_runtime_status, browser_execution_mode = self._inspect_inline_javascript_dom(html)
            if browser_execution_mode == "PLAYWRIGHT_INLINE_JS_DOM":
                execution_mode = browser_execution_mode
                evidence.append("Rendered the fetched HTML in a network-denied headless browser; external requests and form submissions were blocked.")
            elif browser_runtime_status == "BROWSER_RUNTIME_FAILED":
                evidence.append("Optional browser DOM inspection failed; static HTML inspection was used instead.")
            else:
                evidence.append("Optional browser runtime is unavailable; static HTML inspection was used (JavaScript-generated DOM may be missed).")
        elif html:
            browser_runtime_status = "FIXTURE_HTML_ONLY"
        html_lower = html.lower()
        evidence.append("Analyzed fetched HTML; no credentials were submitted.")
        
        has_login = False
        has_password = False
        credential_risk_indicator = False
        impersonated_brand = None
        external_scripts: List[str] = []
        iframe_sources: List[str] = []
        obfuscated_js = False

        if html:
            title_match = re.search(r"<title[^>]*>(.*?)</title>", html, re.IGNORECASE | re.DOTALL)
            title_text = (title_match.group(1) if title_match else "").lower()
            forms = re.findall(r"<form\b.*?</form>", html, re.IGNORECASE | re.DOTALL)
            form_text = " ".join(forms).lower()

            has_password = 'type="password"' in form_text or "type='password'" in form_text or "type=password" in form_text
            has_login = bool(forms) and (has_password or any(k in form_text for k in ("login", "sign in", "signin")))
            final_host_for_login = (urllib.parse.urlparse(final_destination).hostname or domain).lower().rstrip(".")
            established_login_host = any(
                final_host_for_login == trusted or final_host_for_login.endswith("." + trusted)
                for trusted in self.ESTABLISHED_LOGIN_DOMAINS
            ) or any(
                final_host_for_login == trusted or final_host_for_login.endswith("." + trusted)
                for domains in self.BRAND_DOMAINS.values() for trusted in domains
            )
            if has_login:
                evidence.append("Credential submission form present on page.")
            if has_password:
                evidence.append("Password input field detected.")
            credential_risk_indicator = has_login and has_password and not established_login_host
            if credential_risk_indicator:
                # A password-collecting form on an unestablished destination is
                # a meaningful review signal, but is not by itself proof of theft.
                risk_score += 40.0
                evidence.append("Credential form and password field on an unestablished destination; analyst review required.")
            elif has_login and has_password:
                evidence.append("Credential form is hosted on an established login domain; form presence alone is not treated as malicious.")
            elif has_login or has_password:
                risk_score += 10.0
                evidence.append("Partial credential-form indicator observed; insufficient by itself to establish phishing.")

            # Brand impersonation: a credential form branded as a company the host does not belong to.
            if has_login:
                final_host = (urllib.parse.urlparse(final_destination).hostname or domain).lower()
                for brand, keywords in self.BRAND_KEYWORD_MAP.items():
                    if any(kw in title_text or kw in form_text for kw in keywords):
                        legit = self.BRAND_DOMAINS.get(brand, [])
                        if not any(final_host == d or final_host.endswith("." + d) for d in legit):
                            impersonated_brand = brand
                            risk_score += 45.0
                            evidence.append(f"Credential form branded as {brand} on non-{brand} host '{final_host}'.")
                        break

            # Heavily obfuscated inline JavaScript (common minified JS alone is not a signal)
            inline_scripts = " ".join(re.findall(r"<script\b(?![^>]*\bsrc=)[^>]*>(.*?)</script>", html, re.IGNORECASE | re.DOTALL)).lower()
            if re.search(r"(eval|document\.write)\s*\(\s*(unescape|atob|decodeuricomponent)\s*\(", inline_scripts):
                obfuscated_js = True
                risk_score += 35.0
                evidence.append("Inline script decodes and evaluates an obfuscated payload.")

            for script_match in re.findall(r'<script[^>]+src=["\']([^"\']+)["\']', html, re.IGNORECASE):
                external_scripts.append(script_match)
            for iframe_match in re.findall(r'<iframe[^>]+src=["\']([^"\']+)["\']', html, re.IGNORECASE):
                iframe_sources.append(iframe_match)

        page_features = UrlPageFeatures(
            title="Secure Sign-In" if has_login else "Landing Page",
            has_login_form=has_login,
            has_password_field=has_password,
            impersonated_brand=impersonated_brand,
            typosquatted_brand=typosquatted_brand,
            external_scripts=external_scripts,
            iframe_sources=iframe_sources,
            obfuscated_javascript=obfuscated_js
        )

        # 5. Determine Verdict and Threat Category
        risk_score = round(min(risk_score, 100.0), 1)

        if risk_score >= 70.0:
            verdict = "MALICIOUS"
            if impersonated_brand or (has_login and has_password):
                threat_category = "CREDENTIAL_PHISHING"
            elif obfuscated_js:
                threat_category = "BROWSER_EXPLOIT"
            else:
                threat_category = "DECEPTIVE_REDIRECT"
        elif risk_score >= 40.0:
            verdict = "SUSPICIOUS"
            threat_category = "SUSPICIOUS_REDIRECT"
        else:
            verdict = "CLEAN"
            threat_category = None

        investigation_status = "COMPLETED" if fetch_completed else "INCONCLUSIVE"
        if not fetch_completed and verdict == "CLEAN":
            verdict = "INCONCLUSIVE"
            threat_category = "INVESTIGATION_INCOMPLETE"
            evidence.append("No malicious indicator was confirmed, but destination content was not successfully inspected; this is not a clean verdict.")

        return UrlSandboxReport(
            scan_id=scan_id,
            submitted_url=normalized.original_url,
            final_destination_url=final_destination,
            redirect_chain=redirect_chain,
            is_ip_based=is_ip,
            is_punycode_homograph=is_puny,
            is_shortener=is_shortener,
            network_guard_blocked=False,
            page_features=page_features,
            credential_risk_indicator=credential_risk_indicator,
            verdict=verdict,
            threat_category=threat_category,
            risk_score=risk_score,
            evidence=evidence,
            browser_runtime_status=browser_runtime_status,
            capabilities={"browser_js": browser_runtime_status == "AVAILABLE_NETWORK_DISABLED",
                          "browser_dom": browser_runtime_status == "AVAILABLE_NETWORK_DISABLED",
                          "network": True, "redirect_chain": True, "screenshot": False, "download": False},
            sandbox_scope="NETWORK_DENIED_INLINE_BROWSER" if browser_runtime_status == "AVAILABLE_NETWORK_DISABLED" else "STATIC_HTTP_ANALYSIS",
            sandbox_capability="INLINE_JS_DOM_ONLY" if browser_runtime_status == "AVAILABLE_NETWORK_DISABLED" else "STATIC_HTTP_ONLY",
            execution_mode=execution_mode,
            investigation_status=investigation_status,
            http_status=http_status,
            resolved_ips=network_metadata.get("resolved_ips", []),
            dns_records=network_metadata.get("dns_records", {}),
            hosting_provider=None,
            asn=None,
            domain_registration={"status": "NOT_CONFIGURED", "detail": "RDAP/domain registration lookup is not configured."},
            tls_certificate=network_metadata.get("tls_certificate", {}),
            network_hops=network_hops
        )
