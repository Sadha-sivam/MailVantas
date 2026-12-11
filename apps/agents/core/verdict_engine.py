"""
VerdictEngine: the single source of truth for an email's risk verdict.

The verdict is computed exclusively from typed Evidence records in the InvestigationState.
Every point of risk is attributed to a concrete evidence ID; nothing is added for an
indicator that was not observed. Absent data stays absent (e.g. missing authentication
results are reported as UNKNOWN, never as a pass).
"""

from __future__ import annotations

from typing import Dict, List, Optional

from pydantic import BaseModel, Field

from apps.agents.core.investigation_state import Evidence, InvestigationState


class VerdictFactor(BaseModel):
    component: str
    delta: float
    reason: str
    evidence_id: str


class EmailVerdict(BaseModel):
    verdict: str = "BENIGN"  # BENIGN, SUSPICIOUS, MALICIOUS, INCONCLUSIVE
    severity: str = "LOW"  # LOW, MEDIUM, HIGH, CRITICAL
    risk_score: float = 0.0
    confidence: float = 0.5
    evidence_sufficiency: str = "LOW"  # LOW, MEDIUM, HIGH
    factors: List[VerdictFactor] = Field(default_factory=list)
    title: str = "No malicious indicators observed"
    threat_category: str = "No Threat Observed"
    interaction_required: str = "NONE"
    cve: Optional[str] = None
    cve_in_kev: bool = False
    forced_authentication: bool = False
    email_category: str = "UNKNOWN_FIRST_CONTACT"
    coverage: Dict[str, object] = Field(default_factory=dict)
    inconclusive_reasons: List[Dict[str, str]] = Field(default_factory=list)
    recommended_action: str = "WAIT_FOR_RECHECK"
    recommended_action_reason: str = "Investigation coverage is not yet sufficient."
    user_summary: str = "The available evidence is not sufficient to reach a conclusion."
    skipped_checks: List[str] = Field(default_factory=list)


# (evidence_type, component label, delta, reason template). Each type is counted at most once.
_WEIGHTS: Dict[str, tuple] = {
    "MONIKER_URI": ("Forced-authentication / moniker URI", 45.0, "Message contains a non-network URI scheme that can trigger client-side NTLM leakage or rendering exploitation"),
    "UNC_PATH": ("UNC path reference", 45.0, "Message references a remote UNC/SMB path that can force outbound authentication"),
    "DECEPTIVE_LINK": ("Deceptive link", 25.0, "Displayed link text points to a different destination than the actual href"),
    "ACTIVE_SCRIPT": ("Active scripting", 20.0, "Script content embedded in the message body"),
    "DATA_URI": ("Inline data URI payload", 10.0, "Inline data: URI payload embedded in the message body"),
}

SEVERITY_THRESHOLDS = [(70.0, "CRITICAL"), (45.0, "HIGH"), (20.0, "MEDIUM")]
VERDICT_THRESHOLDS = [(45.0, "MALICIOUS"), (20.0, "SUSPICIOUS")]


def _first(state: InvestigationState, evidence_type: str) -> Optional[Evidence]:
    for ev in state.evidence.values():
        if ev.evidence_type == evidence_type:
            return ev
    return None


def _all(state: InvestigationState, evidence_type: str) -> List[Evidence]:
    return [ev for ev in state.evidence.values() if ev.evidence_type == evidence_type]


def severity_for(score: float) -> str:
    for threshold, label in SEVERITY_THRESHOLDS:
        if score >= threshold:
            return label
    return "LOW"


def verdict_for(score: float) -> str:
    for threshold, label in VERDICT_THRESHOLDS:
        if score >= threshold:
            return label
    return "BENIGN"


def _unicode_risk(ev: Evidence) -> tuple[float, str, str]:
    details = ev.metadata.get("unicode_details") or {}
    anomaly = str(details.get("anomaly_type") or ev.metadata.get("indicator_type") or "UNKNOWN").upper()
    location = str(details.get("location") or ev.location or "").upper()
    if anomaly in {"RTLO", "BIDI_OVERRIDE"}:
        return 35.0, "Unicode directional override", "Bidirectional control characters can visually reorder text; inspect the exact affected field."
    if anomaly in {"UNICODE_TAG", "TAG"}:
        return 40.0, "Unicode tag payload", "Unicode tag characters were observed; verify whether the hidden tag sequence is expected in this message."
    if anomaly in {"MIXED_SCRIPT", "CONFUSABLE_HOMOGLYPH"}:
        return 25.0, "Mixed-script lookalike text", "Latin and confusable Greek/Cyrillic characters were observed together."
    if anomaly == "ZERO_WIDTH":
        # ZWJ/ZWNJ and narrow no-break spaces are common in legitimate languages,
        # emoji and typography. Their presence alone is a weak signal.
        if location.startswith(("HEADER: FROM", "HEADER: REPLY-TO", "FILENAME:")):
            return 10.0, "Zero-width formatting in an identity or filename", "A zero-width character appears in a sender, reply destination, or filename; compare the exact text before trusting it."
        return 5.0, "Zero-width formatting character", "A zero-width formatting character was observed. This is common in legitimate text and is not suspicious by itself."
    return 5.0, "Unclassified Unicode formatting", "An unusual Unicode character was observed; its context has not established malicious intent."


def compute_verdict(state: InvestigationState) -> EmailVerdict:
    factors: List[VerdictFactor] = []

    def add(component: str, delta: float, reason: str, ev: Evidence):
        factors.append(VerdictFactor(component=component, delta=round(delta, 1), reason=reason, evidence_id=ev.id))

    impersonation = _first(state, "BRAND_IMPERSONATION")
    if impersonation:
        add(
            "Brand impersonation",
            30.0,
            f"Display name claims {impersonation.metadata.get('brand', 'a trusted brand')}, "
            f"but sender domain is {impersonation.metadata.get('sender_domain', 'unverified')}",
            impersonation,
        )

    auth = _first(state, "AUTHENTICATION")
    if auth:
        # Score mechanisms independently. Hard SPF/DKIM failures are stronger
        # than SPF softfail or DMARC policy/alignment failure. A DMARC failure
        # alone does not establish spoofing without corroborating evidence.
        spf = str(auth.metadata.get("spf", "none") or "none").strip().lower()
        dkim = str(auth.metadata.get("dkim", "none") or "none").strip().lower()
        dmarc = str(auth.metadata.get("dmarc", "none") or "none").strip().lower()
        auth_points = 0.0
        auth_reasons = []
        if spf == "fail":
            auth_points += 20.0
            auth_reasons.append("SPF hard fail")
        elif spf == "softfail":
            auth_points += 5.0
            auth_reasons.append("SPF softfail (weak warning)")
        elif spf == "neutral":
            auth_points += 2.5
            auth_reasons.append("SPF neutral result")
        if dkim == "fail":
            auth_points += 20.0
            auth_reasons.append("DKIM fail")
        if dmarc in ("fail", "reject", "quarantine"):
            auth_points += 5.0
            auth_reasons.append("DMARC fail/policy result; alignment needs context")
        auth_points = min(auth_points, 25.0)

        # Backward compatibility for older persisted evidence that only has
        # result=FAIL and does not retain individual mechanism statuses.
        has_mechanism_fields = any(k in auth.metadata for k in ("spf", "dkim", "dmarc"))
        if not has_mechanism_fields and auth.metadata.get("result") == "FAIL":
            auth_points = 25.0
            auth_reasons = ["Legacy authentication failure (mechanism details unavailable)"]

        if auth_points > 0:
            add("Sender authentication signals", auth_points,
                "; ".join(auth_reasons) + f" ({auth.value})", auth)
        elif auth.metadata.get("result") == "ANOMALY":
            add("Sender authentication anomaly", 10.0,
                f"Authentication processing anomaly detected ({auth.value})", auth)

    for ev_type, (component, delta, reason) in _WEIGHTS.items():
        if ev_type == "DECEPTIVE_LINK":
            continue
        ev = _first(state, ev_type)
        if ev:
            add(component, delta, reason, ev)

    unicode_findings = [ev for ev in _all(state, "UNICODE_ANOMALY") if ev.status not in {"UNKNOWN", "CONTRADICTED"}]
    if unicode_findings:
        ranked = [(ev, *_unicode_risk(ev)) for ev in unicode_findings]
        unicode_ev, unicode_delta, unicode_component, unicode_reason = max(ranked, key=lambda item: item[1])
        add(unicode_component, unicode_delta, unicode_reason, unicode_ev)

    attachments = _all(state, "ATTACHMENT_ANALYSIS")
    if attachments:
        worst = max(attachments, key=lambda e: float(e.metadata.get("risk_score", 0.0) or 0.0))
        att_risk = float(worst.metadata.get("risk_score", 0.0) or 0.0)
        if att_risk > 0:
            add("Attachment risk", att_risk * 0.6, f"Static attachment analysis scored {att_risk:.0f}/100 ({worst.subject or 'attachment'})", worst)
    motw = _first(state, "ATTACHMENT_PE")
    if motw:
        add("Mark-of-the-Web evasion container", 15.0, "Container format that strips Mark-of-the-Web around an executable payload", motw)

    # Correlate URL findings so multiple detectors on the same URL do not
    # independently inflate risk. Different URLs remain independent.
    url_findings = {}

    def url_group_key(ev):
        key = ev.subject or ev.metadata.get("url")
        return str(key).strip() if key else f"unlinked:{ev.id}"

    def add_url_candidate(ev, component, delta, reason):
        key = url_group_key(ev)
        url_findings.setdefault(key, []).append((delta, component, reason, ev))

    for ev in _all(state, "DECEPTIVE_LINK"):
        add_url_candidate(
            ev, "Deceptive link", 25.0,
            f"Displayed link text points to a different destination ({url_group_key(ev)})",
        )

    # Temporary public tunnel hostnames are dual-use infrastructure. Their
    # presence is not proof of phishing, but must never be treated as neutral:
    # require analyst review / deeper inspection even when reputation feeds
    # have no listing. Keep this at SUSPICIOUS (20), not MALICIOUS.
    tunnel_suffixes = (
        "trycloudflare.com", "ngrok-free.app", "ngrok.io",
        "ngrok.app", "loca.lt", "serveo.net", "localtunnel.me",
    )

    def is_temporary_tunnel(value: object) -> bool:
        from urllib.parse import urlsplit
        raw = str(value or "").strip()
        if not raw:
            return False
        candidate = raw if "://" in raw else "https://" + raw
        try:
            host = (urlsplit(candidate).hostname or "").lower().rstrip(".")
        except ValueError:
            return False
        return any(host == suffix or host.endswith("." + suffix) for suffix in tunnel_suffixes)

    sandbox_tunnel_present = any(
        is_temporary_tunnel(sb.subject or sb.metadata.get("final_destination_url") or sb.metadata.get("url"))
        for sb in _all(state, "BEHAVIORAL_SANDBOX")
    )
    for rep in _all(state, "URL_REPUTATION"):
        if rep.metadata.get("is_malicious") is True and rep.status != "UNKNOWN":
            add_url_candidate(
                rep, "Threat-intel reputation", 45.0,
                f"Reputation feed flagged {url_group_key(rep)} as malicious",
            )
        elif is_temporary_tunnel(rep.subject or rep.metadata.get("url")) and not sandbox_tunnel_present:
            # When sandbox evidence exists for the tunnel URL, its tunnel
            # signal is added alongside page behaviour below. Avoid counting
            # the same infrastructure signal again under a domain-only key.
            add_url_candidate(
                rep, "Temporary tunnel infrastructure", 20.0,
                f"Destination uses temporary public-tunnel infrastructure ({url_group_key(rep)}); this is dual-use hosting, not proof of malware, and requires manual review",
            )

    sandbox_scores = {"MALICIOUS": 35.0, "BLOCKED_SSRF": 20.0, "SUSPICIOUS": 15.0}
    for sb in _all(state, "BEHAVIORAL_SANDBOX"):
        verdict_value = str(sb.metadata.get("verdict", "")).upper()
        if verdict_value in sandbox_scores:
            reason = "URL analysis verdict " + verdict_value
            if verdict_value == "BLOCKED_SSRF":
                reason += " (link targets a private/internal network destination)"
            add_url_candidate(
                sb, "Link analysis", sandbox_scores[verdict_value], reason,
            )

        # Preserve and score structured credential indicators even when an
        # older sandbox verdict says CLEAN. A form + password field on an
        # unestablished host warrants review, but does not prove phishing.
        page_features = sb.metadata.get("page_features") or {}
        credential_form = bool(
            sb.metadata.get("credential_form_present")
            or (page_features.get("has_login_form") if isinstance(page_features, dict) else False)
        )
        password_field = bool(
            sb.metadata.get("password_field_present")
            or (page_features.get("has_password_field") if isinstance(page_features, dict) else False)
        )
        evidence_text = " ".join(str(x).lower() for x in (sb.metadata.get("evidence") or []))
        if "credential_risk_indicator" in sb.metadata:
            credential_risk = sb.metadata.get("credential_risk_indicator") is True
        else:
            credential_risk = (credential_form and password_field) or (
                "credential submission form present on page" in evidence_text
                and "password input field detected" in evidence_text
                and "established login domain" not in evidence_text
            )
        if credential_risk:
            add_url_candidate(
                sb, "Credential collection form", 30.0,
                "A credential submission form and password field were observed on an unestablished destination; this is a review signal, not proof of credential theft",
            )

        sandbox_url = sb.subject or sb.metadata.get("final_destination_url") or sb.metadata.get("url")
        if is_temporary_tunnel(sandbox_url):
            add_url_candidate(
                sb, "Temporary tunnel infrastructure", 20.0,
                f"Destination uses temporary public-tunnel infrastructure ({url_group_key(sb)}); this is dual-use hosting, not proof of malware, and requires manual review",
            )

    for candidates in url_findings.values():
        delta, component, reason, ev = max(candidates, key=lambda item: item[0])
        add(component, delta, reason, ev)

    cve = None
    cve_in_kev = False
    kev = _first(state, "CISA_KEV_MATCH")
    if kev:
        cve = kev.metadata.get("cve_id")
        cve_in_kev = bool(kev.metadata.get("is_in_kev"))
        if cve_in_kev:
            add("Known exploited vulnerability", 10.0, f"{cve} is listed in the CISA KEV catalog", kev)
    elif _first(state, "CVE_CANDIDATE"):
        cve = _first(state, "CVE_CANDIDATE").metadata.get("cve_id")

    score = round(min(100.0, sum(f.delta for f in factors)), 1)
    severity = severity_for(score)
    verdict = verdict_for(score)
    # Compute coverage from checks that actually ran. Absence of evidence is not a pass.
    def area(status: str, value: float, reason: str) -> dict:
        return {"status": status, "percent": round(value, 1), "reason": reason}

    auth_pass = bool(auth and auth.metadata.get("result") == "PASS"
                     and all(str(auth.metadata.get(name, "")).lower() == "pass" for name in ("spf", "dkim", "dmarc")))
    unicode_ran = any(t.tool_name == "UnicodeAnalyzer" and t.status == "COMPLETED" for t in state.executed_tools)
    link_urls = [str(a.raw_data) for a in state.artifacts if a.artifact_type == "URL_STRING"
                 and str(a.raw_data).lower().startswith(("http://", "https://"))]
    sandbox = _all(state, "BEHAVIORAL_SANDBOX")
    reputation = _all(state, "URL_REPUTATION")
    q03_resolved = bool(state.questions.get("Q-03") and state.questions["Q-03"].status == "RESOLVED")
    # Q-03 resolution is authoritative. Reputation is optional enrichment:
    # an unavailable feed must not independently invalidate otherwise sufficient
    # evidence. A completed sandbox without corroboration still leaves Q-03 open.
    link_complete = not link_urls or (q03_resolved and bool(sandbox))
    attachment_artifacts = [a for a in state.artifacts if a.artifact_type == "ATTACHMENT_PAYLOAD"]
    attachment_results = _all(state, "ATTACHMENT_ANALYSIS")
    attachment_complete = not attachment_artifacts or (
        len(attachment_results) >= len(attachment_artifacts)
        and all(e.metadata.get("investigation_status", "COMPLETED") == "COMPLETED" for e in attachment_results)
    )
    sender_history = bool(_all(state, "HISTORICAL_COMMUNICATION"))
    coverage_areas = {
        "identity": area("COMPLETE" if auth_pass else "PARTIAL", 100 if auth_pass else 0,
                          "SPF, DKIM and DMARC all reported pass" if auth_pass else "All three SPF/DKIM/DMARC pass results were not recorded"),
        "content": area("COMPLETE" if unicode_ran else "NOT_RUN", 100 if unicode_ran else 0,
                         "Unicode/content checks completed" if unicode_ran else "Unicode/content checks were not recorded as completed"),
        "links": area("NOT_APPLICABLE" if not link_urls else ("COMPLETE" if link_complete else "PARTIAL"),
                      100 if not link_urls or link_complete else 0,
                      "No network links were present" if not link_urls else ("Link-cluster checks completed" if link_complete else "One or more destination-domain or redirect-cluster checks remain incomplete")),
        "attachments": area("NOT_APPLICABLE" if not attachment_artifacts else ("COMPLETE" if attachment_complete else "PARTIAL"),
                             100 if not attachment_artifacts or attachment_complete else 0,
                             "No attachments were present" if not attachment_artifacts else ("All attachments received completed static analysis" if attachment_complete else "One or more attachments could not be fully analysed")),
        "context": area("COMPLETE" if sender_history else "NOT_RUN", 100 if sender_history else 0,
                         "Retained sender history was checked" if sender_history else "No sender-history result was recorded"),
    }
    coverage_percent = round(sum(v["percent"] for v in coverage_areas.values()) / len(coverage_areas), 1)
    coverage = {"areas": coverage_areas, "overall_percent": coverage_percent}
    unresolved_required = any(q.id in {"Q-01", "Q-02", "Q-03", "Q-05"} and q.status == "UNRESOLVED"
                              for q in state.questions.values())
    incomplete_artifact_evidence = any(
        ev.metadata.get("investigation_status") == "INCONCLUSIVE"
        for ev in _all(state, "BEHAVIORAL_SANDBOX") + _all(state, "ATTACHMENT_ANALYSIS")
    )
    if verdict == "BENIGN" and (coverage_percent < 80.0 or unresolved_required or incomplete_artifact_evidence):
        verdict = "INCONCLUSIVE"

    forced_auth = bool(_first(state, "MONIKER_URI") or _first(state, "UNC_PATH"))
    if forced_auth:
        title = "Forced-authentication / moniker link exploitation attempt"
        category = "Forced Authentication (Moniker/UNC)"
        interaction = "VIEW"
    elif impersonation:
        title = "Suspected brand impersonation"
        category = "Brand Impersonation / Phishing"
        interaction = "CLICK"
    elif any(f.component == "Threat-intel reputation" for f in factors):
        title = "Link to known-malicious infrastructure"
        category = "Malicious URL"
        interaction = "CLICK"
    elif _first(state, "DECEPTIVE_LINK"):
        title = "Deceptive phishing link"
        category = "Credential Phishing"
        interaction = "CLICK"
    elif any(f.component == "Credential collection form" for f in factors):
        title = "Suspicious credential collection destination"
        category = "Credential Phishing"
        interaction = "CLICK"
    elif any(f.component.startswith("Attachment") or f.component.startswith("Mark-of") for f in factors):
        title = "High-risk attachment"
        category = "Malicious Attachment"
        interaction = "OPEN_ATTACHMENT"
    elif unicode_findings:
        unicode_factor = next((factor for factor in factors if factor.component.startswith("Unicode") or factor.component.startswith("Mixed-script")), None)
        if unicode_factor and unicode_factor.delta >= 20.0:
            title = "Suspicious Unicode obfuscation in message"
            category = "Obfuscation / Evasion"
            interaction = "VIEW"
        else:
            title = "Unusual Unicode formatting observed"
            category = "Unicode Formatting Anomaly"
            interaction = "NONE"
    elif auth and auth.metadata.get("result") == "FAIL":
        title = "Unauthenticated sender (SPF/DMARC failure)"
        category = "Sender Spoofing"
        interaction = "NONE"
    else:
        title = "No malicious indicators observed"
        category = "No Threat Observed"
        interaction = "NONE"
    if incomplete_artifact_evidence:
        title = "Investigation incomplete — one or more URL or attachment checks did not finish"
        category = "Investigation Incomplete"
        interaction = "VIEW"
    elif verdict == "INCONCLUSIVE":
        title = "Investigation incomplete — safety could not be confirmed"
        category = "Investigation Incomplete"
        interaction = "VIEW"
    if cve:
        title = f"{title} ({cve})"


    unresolved = sum(1 for q in state.questions.values() if q.status == "UNRESOLVED")
    failed_tools = sum(1 for t in state.executed_tools if t.status in {"FAILED", "TIMEOUT"})
    unresolved_high = any(
        c.resolution == "UNRESOLVED" and c.impact in {"HIGH", "CRITICAL"}
        for c in state.contradictions
    )
    unresolved_medium = any(
        c.resolution == "UNRESOLVED" and c.impact == "MEDIUM"
        for c in state.contradictions
    )

    if not state.is_complete or unresolved > 0 or failed_tools > 0 or unresolved_high:
        evidence_sufficiency = "LOW"
    elif unresolved_medium:
        evidence_sufficiency = "MEDIUM"
    elif state.questions and all(q.status == "RESOLVED" for q in state.questions.values()):
        evidence_sufficiency = "HIGH"
    else:
        evidence_sufficiency = "MEDIUM"

    resolved = sum(1 for q in state.questions.values() if q.status == "RESOLVED")
    total_q = len(state.questions)
    resolved_ratio = resolved / total_q if total_q else 0.0
    confidence = 0.5 + (0.45 * resolved_ratio)

    confidence_cap = {
        "LOW": 0.50,
        "MEDIUM": 0.75,
        "HIGH": 0.95,
    }[evidence_sufficiency]
    confidence = round(min(confidence, confidence_cap), 2)

    reasons: List[Dict[str, str]] = []
    for question in state.questions.values():
        if question.status == "UNRESOLVED":
            reasons.append({"code": f"{question.id}_UNRESOLVED", "message": question.text})
    if coverage_percent < 80.0:
        reasons.append({"code": "COVERAGE_BELOW_THRESHOLD", "message": f"Only {coverage_percent:.1f}% of the defined check areas are complete or not applicable; the required threshold is 80%."})
    if incomplete_artifact_evidence:
        reasons.append({"code": "ARTIFACT_ANALYSIS_INCOMPLETE", "message": "At least one URL or attachment analysis did not complete."})
    recommended = {
        "MALICIOUS": ("REPORT_PHISHING", "Recorded evidence indicates malicious activity; do not interact with the message."),
        "SUSPICIOUS": ("REVIEW_MANUALLY", "A suspicious signal was recorded; inspect the evidence before taking action."),
        "INCONCLUSIVE": ("WAIT_FOR_RECHECK", "Some required checks could not be completed; retry them before deciding."),
        "BENIGN": ("NO_ACTION_NEEDED", "No threat indicators were found in the completed checks; this is not a guarantee of safety."),
    }[verdict]
    if verdict == "BENIGN":
        summary = f"No threat indicators were found in the completed checks ({coverage_percent:.0f}% coverage). This does not prove the message is safe."
    elif verdict == "INCONCLUSIVE":
        summary = f"The investigation could not reach a conclusion ({coverage_percent:.0f}% coverage). {reasons[0]['message'] if reasons else 'Some checks remain incomplete.'}"
    elif incomplete_artifact_evidence:
        summary = f"The message is {verdict.lower()} based on the recorded indicators, but one or more URL or attachment checks did not finish ({coverage_percent:.0f}% coverage). Do not treat this as a clean result; retry the scan or review manually."
    else:
        summary = f"The investigation recorded {verdict.lower()} indicators ({len(factors)} scored factors). Review the cited evidence before taking action."
    category_headers = {}
    for artifact in state.artifacts:
        if artifact.artifact_type == "MIME_HEADER" and isinstance(artifact.raw_data, dict):
            category_headers = {str(k).lower(): str(v) for k, v in artifact.raw_data.items()}
            break
    email_category = "MARKETING_BULK" if any(k in category_headers for k in ("list-unsubscribe", "list-id")) else "UNKNOWN_FIRST_CONTACT"
    skipped = []
    if not attachment_artifacts:
        skipped.append("Attachment analysis (not applicable: no attachments)")
    if not link_urls:
        skipped.append("URL reputation and redirect analysis (not applicable: no network links)")

    return EmailVerdict(
        verdict=verdict,
        severity=severity,
        risk_score=score,
        confidence=confidence,
        evidence_sufficiency=evidence_sufficiency,
        factors=factors,
        title=title,
        threat_category=category,
        interaction_required=interaction,
        cve=cve,
        cve_in_kev=cve_in_kev,
        forced_authentication=forced_auth,
        email_category=email_category,
        coverage=coverage,
        inconclusive_reasons=reasons,
        recommended_action=recommended[0],
        recommended_action_reason=recommended[1],
        user_summary=summary,
        skipped_checks=skipped,
    )
