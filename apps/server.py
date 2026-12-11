"""
MailVantas API server.

All /api/v1 routes require a verified HS256 JWT (see apps/agents/core/security_principal.py).
The tenant is always taken from the token; client-supplied tenant hints are only consistency checks.
"""

import asyncio
import datetime
import logging
import os
import sys
import threading
import uuid
from pathlib import Path
from dotenv import load_dotenv
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
from typing import Any, Dict, Optional

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile

# Load project-root .env before any connector/auth module reads os.environ.
load_dotenv(Path(__file__).resolve().parents[1] / ".env", override=False)
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, StreamingResponse

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from apps.agents.investigation_service import InvestigationService, deduplicate_gmail_incidents, new_incident_id
from apps.agents.core.context_change import build_context_comparison
from apps.agents.ingestion.ingestion_service import ProviderNeutralIngestionService
from apps.agents.ingestion.gmail_oauth import GmailOAuthConnector, GmailConnectorError
from apps.agents.core.tool_registry import ToolRegistry
from apps.agents.core.event_system import EventStreamManager
from apps.agents.core.integration_center import IntegrationManager
from apps.agents.core.agent_builder import PlannerSettings, get_planner_settings, save_planner_settings
from apps.agents.core.trust_score import TrustScoreCalculator
from apps.agents.core.incident_graph import build_incident_graph
from apps.agents.core.production_manager import ProductionManager, PlatformMode
from apps.agents.core.approval_manager import ApprovalManager, get_hmac_secret_key
from apps.agents.core.security_principal import (
    AuthenticatedPrincipal,
    create_principal_token,
    get_authenticated_principal,
    get_environment,
    get_jwt_secret_key,
    is_local_auth_fallback_enabled,
    is_local_single_user_mode,
    is_loopback_request,
    is_trusted_local_browser_request,
    is_production_mode,
    resolve_authorized_tenant,
)

MAX_EML_BYTES = int(os.getenv("MAILVANTAS_MAX_EML_BYTES", str(25 * 1024 * 1024)))
ADMIN_ROLES = {"ADMIN", "SOC_ADMIN"}
SOC_READ_ROLES = {"SOC_ANALYST", "INCIDENT_RESPONDER", "SOC_ADMIN", "ADMIN"}
SAMPLE_EML = os.path.join(os.path.dirname(__file__), "..", "packages", "email_parser", "samples",
                          "synthetic_cve_2023_35636_rendering_exploit.eml")


async def _gmail_reconciliation_worker() -> None:
    """Poll connected Gmail mailboxes and recover changes missed during downtime.

    Gmail Pub/Sub requires a public HTTPS push endpoint and a configured Google
    Cloud topic. This local-first worker uses the Gmail History API cursor, so it
    works on localhost and resumes after process restarts.
    """
    try:
        configured_interval = int(os.getenv("MAILVANTAS_GMAIL_POLL_SECONDS", "60"))
    except (TypeError, ValueError):
        configured_interval = 60
    interval = max(15, min(3600, configured_interval))
    await asyncio.sleep(5)
    while True:
        try:
            revocation_result = await asyncio.to_thread(gmail_connector.retry_pending_revocations)
            if revocation_result.get("revoked"):
                logger.info("Retried %s pending Gmail OAuth revocation(s)", revocation_result["revoked"])
            tenants = await asyncio.to_thread(gmail_connector.connected_tenants)
            for tenant_id in tenants:
                try:
                    result = await asyncio.to_thread(gmail_connector.sync_mailbox, tenant_id, 100, "in:inbox category:primary")
                    logger.info("Gmail reconciliation completed for tenant %s: mode=%s listed=%s ingested=%s",
                                tenant_id, result.get("mode"), result.get("listed"), result.get("ingested"))
                except GmailConnectorError as exc:
                    logger.warning("Gmail reconciliation unavailable for tenant %s: %s", tenant_id, exc)
                except Exception:
                    logger.exception("Unexpected Gmail reconciliation failure for tenant %s", tenant_id)
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("Could not enumerate connected Gmail mailboxes")
        await asyncio.sleep(interval)


@asynccontextmanager
async def lifespan(_: FastAPI):
    # Fail closed on insecure configuration before serving any request.
    get_environment()
    get_jwt_secret_key()
    is_local_auth_fallback_enabled()
    is_local_single_user_mode()
    get_hmac_secret_key()
    gmail_monitor_task = asyncio.create_task(_gmail_reconciliation_worker())
    try:
        yield
    finally:
        gmail_monitor_task.cancel()
        try:
            await gmail_monitor_task
        except asyncio.CancelledError:
            pass


app = FastAPI(title="MailVantas API", version="1.1.0", lifespan=lifespan)

_cors_raw = os.getenv("MAILVANTAS_CORS_ORIGINS", "").strip() or "http://localhost:3000,http://127.0.0.1:3000"
_cors = [o.strip() for o in _cors_raw.split(",") if o.strip()]
app.add_middleware(
    CORSMiddleware,
    allow_origins=_cors,
    allow_credentials=False,
    allow_methods=["GET", "POST", "DELETE"],
    allow_headers=["Authorization", "Content-Type", "X-Tenant-ID", "Accept"],
)

investigation_service = InvestigationService()
provider_ingestion_service = ProviderNeutralIngestionService(
    investigation_service, max_message_bytes=MAX_EML_BYTES)
gmail_connector = GmailOAuthConnector(investigation_service.durable_storage, provider_ingestion_service)
_investigation_pool = ThreadPoolExecutor(
    max_workers=int(os.getenv("MAILVANTAS_MAX_CONCURRENT_INVESTIGATIONS", "4")), thread_name_prefix="investigation")
_running: Dict[str, str] = {}  # incident_id -> tenant_id for investigations still in progress
_running_lock = threading.Lock()
# Re-analysis is a potentially slow Gmail fetch + full investigation. Keep it
# off the request lifecycle and expose tenant-scoped job status to the UI.
_reanalysis_jobs: Dict[str, Dict[str, Any]] = {}
_reanalysis_active: Dict[tuple[str, str], str] = {}
_reanalysis_lock = threading.Lock()
logger = logging.getLogger("MailVantasAPI")
tool_registry = ToolRegistry.get_instance()
event_manager = EventStreamManager.get_instance()
integration_manager = IntegrationManager.get_instance()
prod_manager = ProductionManager.get_instance()
approval_manager = ApprovalManager.get_instance()


def record_audit_event(principal: AuthenticatedPrincipal, action: str, details: Optional[Dict[str, Any]] = None) -> None:
    investigation_service.durable_storage.record_audit_log(
        actor=principal.subject_id, action=action, details=details or {}, tenant_id=principal.tenant_id)


def require_any_role(principal: AuthenticatedPrincipal, allowed_roles: set[str], action: str) -> None:
    if not allowed_roles.intersection(principal.roles):
        raise HTTPException(status_code=403, detail=f"Insufficient role for {action}.")


def require_admin(principal: AuthenticatedPrincipal) -> None:
    require_any_role(principal, ADMIN_ROLES, "administrator operation")


def _incident_or_404(incident_id: str, tenant_id: str):
    try:
        inc = investigation_service.get_incident(incident_id, tenant_id=tenant_id)
    except PermissionError:
        # Do not reveal whether an incident exists in another tenant.
        raise HTTPException(status_code=404, detail="Incident not found")
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")
    return inc


# --------------------------------------------------------------------------- #
# Health
# --------------------------------------------------------------------------- #
@app.get("/healthz")
async def healthz():
    """Unauthenticated liveness probe. Reveals no configuration."""
    return {"status": "ok"}


@app.get("/api/v1/system-health")
async def system_health(request: Request):
    principal = get_authenticated_principal(request)
    db_ok, db_msg = investigation_service.durable_storage.check_health()
    integrations = integration_manager.list_integrations(probe=False)
    return {
        "status": "HEALTHY" if db_ok else "DEGRADED",
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "environment": get_environment(),
        "mode": prod_manager.current_mode.value,
        "is_production": prod_manager.is_production(),
        "database": db_msg if ADMIN_ROLES.intersection(principal.roles) else ("OK" if db_ok else "ERROR"),
        "integrations": {i["integration_id"]: i["status"] for i in integrations},
    }


@app.get("/api/v1/readiness")
async def readiness(request: Request):
    """Admin-only readiness report covering the dependencies an investigation actually needs."""
    require_admin(get_authenticated_principal(request))
    checks: Dict[str, Any] = {}
    db_ok, db_msg = investigation_service.durable_storage.check_health()
    checks["database"] = {"ok": db_ok, "detail": db_msg}
    try:
        get_hmac_secret_key()
        checks["approval_secret"] = {"ok": True}
    except RuntimeError as exc:
        checks["approval_secret"] = {"ok": False, "detail": str(exc)}
    try:
        from packages.email_parser.src.mime_parser import MimeParser
        MimeParser().parse_eml(b"From: a@b.example\r\nTo: c@d.example\r\nSubject: t\r\n\r\nbody")
        checks["parser"] = {"ok": True}
    except Exception as exc:
        checks["parser"] = {"ok": False, "detail": str(exc)}
    checks["integrations"] = integration_manager.list_integrations(probe=True)
    ready = all(v.get("ok", True) for k, v in checks.items() if isinstance(v, dict))
    return JSONResponse(status_code=200 if ready else 503, content={"ready": ready, "checks": checks})


# --------------------------------------------------------------------------- #
# Mode & tokens
# --------------------------------------------------------------------------- #
@app.get("/api/v1/mode")
async def get_platform_mode(request: Request):
    get_authenticated_principal(request)
    return prod_manager.get_status_summary()


@app.post("/api/v1/mode")
async def set_platform_mode(request: Request):
    principal = get_authenticated_principal(request)
    require_admin(principal)
    if is_production_mode() or prod_manager.is_production():
        raise HTTPException(status_code=403, detail="Platform mode cannot be changed in a production/staging environment.")
    body = await request.json()
    try:
        new_mode = PlatformMode(str(body.get("mode", "")).upper())
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid mode")
    if new_mode == PlatformMode.PRODUCTION:
        raise HTTPException(status_code=400, detail="PRODUCTION is selected by MAILVANTAS_ENV, not at runtime.")
    prod_manager.set_mode(new_mode)
    record_audit_event(principal, "SET_PLATFORM_MODE", {"mode": new_mode.value})
    return prod_manager.get_status_summary()


@app.post("/api/v1/auth/token")
async def obtain_token(request: Request):
    """
    Development/test only: mints tokens with bounded claims. Disabled in production/staging,
    where tokens must be issued by your identity provider using MAILVANTAS_AUTH_SECRET.
    """
    if is_local_single_user_mode() and not is_trusted_local_browser_request(request):
        raise HTTPException(status_code=403, detail="Local token issuance requires the configured localhost dashboard origin.")
    if is_production_mode():
        raise HTTPException(status_code=404, detail="Not found")
    try:
        body = await request.json()
    except Exception:
        body = {}
    from apps.agents.core.security_principal import RECOGNIZED_ROLES
    if not isinstance(body, dict):
        raise HTTPException(status_code=400, detail="A JSON object with explicit roles is required")
    supplied_roles = body.get("roles")
    if not isinstance(supplied_roles, list) or not supplied_roles:
        raise HTTPException(status_code=400, detail="A non-empty roles list is required")
    if any(not isinstance(role, str) or role not in RECOGNIZED_ROLES for role in supplied_roles):
        raise HTTPException(status_code=400, detail="One or more roles are not recognized")
    roles = list(dict.fromkeys(supplied_roles))
    expires = body.get("expires_in", 3600)
    if not isinstance(expires, (int, float)) or not 0 < expires <= 86400:
        expires = 3600
    subject = str(body.get("subject_id", "dev_analyst"))[:64]
    tenant = str(body.get("tenant_id", "tenant-dev"))[:64]
    token = create_principal_token(subject_id=subject, tenant_id=tenant, roles=roles,
                                   expires_in_seconds=int(expires))
    return {"access_token": token, "token_type": "bearer", "expires_in": int(expires), "tenant_id": tenant, "subject_id": subject}


# --------------------------------------------------------------------------- #
# Gmail mailbox connection (read-only OAuth)
# --------------------------------------------------------------------------- #
@app.post("/api/v1/mailboxes/gmail/connect")
async def connect_gmail(request: Request):
    """Create a short-lived, tenant-bound Google OAuth authorization URL."""
    principal = get_authenticated_principal(request)
    try:
        return gmail_connector.create_authorization(principal.tenant_id, principal.subject_id)
    except GmailConnectorError as exc:
        raise HTTPException(status_code=503, detail=str(exc))


@app.get("/api/v1/mailboxes/gmail/callback")
async def gmail_oauth_callback(code: str = "", state: str = "", error: str = ""):
    """Google OAuth redirect endpoint; signed state supplies tenant identity."""
    if error:
        raise HTTPException(status_code=400, detail="Google authorization was not completed")
    if not code or not state:
        raise HTTPException(status_code=400, detail="OAuth callback requires code and state")
    try:
        result = gmail_connector.complete_authorization(code, state)
        # The signed state is validated and consumed by the connector; decode it only
        # after completion to attribute this callback audit event to its tenant.
        import jwt as _jwt
        from apps.agents.core.security_principal import get_jwt_secret_key
        claims = _jwt.decode(state, get_jwt_secret_key(), algorithms=["HS256"], options={"require": ["exp", "tenant_id", "subject_id"]})
        investigation_service.durable_storage.record_audit_log(
            actor=claims["subject_id"], action="GMAIL_MAILBOX_CONNECTED", details={"email_address": result.get("email_address")},
            tenant_id=claims["tenant_id"])
        return result
    except GmailConnectorError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.get("/api/v1/mailboxes/gmail")
async def gmail_mailbox_status(request: Request):
    principal = get_authenticated_principal(request)
    try:
        return gmail_connector.mailbox_status(principal.tenant_id)
    except GmailConnectorError as exc:
        raise HTTPException(status_code=503, detail=str(exc))


@app.post("/api/v1/mailboxes/gmail/sync")
async def sync_gmail_mailbox(request: Request):
    """Run the initial latest-100 inbox import or an incremental Gmail History sync."""
    principal = get_authenticated_principal(request)
    try:
        body = await request.json()
    except Exception:
        body = {}
    max_results = body.get("max_results", 100) if isinstance(body, dict) else 100
    query = body.get("query", "in:inbox") if isinstance(body, dict) else "in:inbox"
    if not isinstance(max_results, int) or isinstance(max_results, bool) or not isinstance(query, str):
        raise HTTPException(status_code=400, detail="max_results must be an integer and query must be text")
    try:
        result = await asyncio.to_thread(gmail_connector.sync_mailbox, principal.tenant_id, max_results, query)
    except GmailConnectorError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    record_audit_event(principal, "GMAIL_MAILBOX_SYNC", {
        "listed": result.get("listed"), "ingested": result.get("ingested"), "skipped": result.get("skipped")})
    return result


@app.delete("/api/v1/mailboxes/gmail")
async def disconnect_gmail_mailbox(request: Request):
    principal = get_authenticated_principal(request)
    try:
        disconnected = gmail_connector.disconnect(principal.tenant_id)
    except GmailConnectorError as exc:
        raise HTTPException(status_code=503, detail=str(exc))
    if disconnected:
        record_audit_event(principal, "GMAIL_MAILBOX_DISCONNECTED", {})
    return {"provider": "gmail", "disconnected": disconnected}


# --------------------------------------------------------------------------- #
# Incidents & investigations
# --------------------------------------------------------------------------- #
@app.get("/api/v1/incidents")
async def get_incidents(request: Request):
    principal = get_authenticated_principal(request)
    require_any_role(principal, SOC_READ_ROLES, "incident access")
    tenant_id = resolve_authorized_tenant(request, principal)
    limit_param = request.query_params.get("limit", "")
    limit = min(int(limit_param), 2000) if limit_param.isdigit() else 2000
    # Read a broad window before deduplication so repeated historical Gmail
    # rows do not consume the caller's requested page size.
    records = investigation_service.list_incidents(tenant_id=tenant_id, limit=2000)
    unique_records = deduplicate_gmail_incidents(records)
    return [i.model_dump() for i in unique_records[:limit]]




@app.get("/api/v1/gmail/security-status")
async def gmail_security_status(request: Request):
    """Return investigations matched only by exact Gmail message or thread identifiers."""
    principal = get_authenticated_principal(request)
    require_any_role(principal, SOC_READ_ROLES, "Gmail security status")
    tenant_id = resolve_authorized_tenant(request, principal)
    thread_ids = [v for v in request.query_params.getlist("thread_id") if v][:100]
    message_ids = [v for v in request.query_params.getlist("message_id") if v][:100]
    if any(len(v) > 256 for v in thread_ids + message_ids):
        raise HTTPException(status_code=400, detail="Gmail identifiers must be 256 characters or fewer")
    if not thread_ids and not message_ids:
        return {"results": []}
    wanted_threads, wanted_messages = set(thread_ids), set(message_ids)
    incidents = investigation_service.list_incidents(tenant_id=tenant_id, limit=500)
    results = []
    for inc in incidents:
        if str(inc.source_provider or "").lower() != "gmail":
            continue
        if inc.source_thread_id not in wanted_threads and inc.source_message_id not in wanted_messages:
            continue
        verdict = str(inc.verdict or "").upper()
        state = str(inc.status or "").upper()
        if state in {"FAILED", "ERROR", "CANCELLED"}:
            ui_status = "INCONCLUSIVE"
        elif state in {"PENDING", "QUEUED", "INITIALIZING", "PARSING", "INVESTIGATING", "GENERATING_VERDICT"}:
            ui_status = "ANALYZING"
        elif verdict in {"BENIGN", "SUSPICIOUS", "MALICIOUS", "INCONCLUSIVE"}:
            ui_status = verdict
        else:
            ui_status = "INCONCLUSIVE"
        results.append({
            "incident_id": inc.incident_id,
            "source_message_id": inc.source_message_id,
            "source_thread_id": inc.source_thread_id,
            "source_mailbox_id": inc.source_mailbox_id,
            "sender": inc.sender,
            "recipient": inc.recipient,
            "subject": inc.subject,
            "verdict": verdict if verdict in {"BENIGN", "SUSPICIOUS", "MALICIOUS", "INCONCLUSIVE"} else "INCONCLUSIVE",
            "security_status": ui_status,
            "severity": inc.severity,
            "overall_risk_score": inc.overall_risk_score,
            "confidence": inc.confidence,
            "status": state,
            "evidence_summary": inc.evidence_summary,
            "recommended_actions": inc.recommended_actions,
            "timestamp": inc.timestamp,
            "updated_at": inc.updated_at,
        })
    return {"results": results}


@app.get("/api/v1/incidents/{incident_id}")
async def get_incident_detail(incident_id: str, request: Request):
    principal = get_authenticated_principal(request)
    require_any_role(principal, SOC_READ_ROLES, "incident access")
    tenant_id = resolve_authorized_tenant(request, principal)
    return _incident_or_404(incident_id, tenant_id).model_dump()


@app.post("/api/v1/incidents/{incident_id}/reanalyze", status_code=202)
async def reanalyze_gmail_incident(incident_id: str, request: Request):
    """Queue a fresh investigation from Gmail and return immediately with a job ID."""
    principal = get_authenticated_principal(request)
    require_any_role(principal, SOC_READ_ROLES, "Gmail message reanalysis")
    tenant_id = resolve_authorized_tenant(request, principal)
    original = _incident_or_404(incident_id, tenant_id)
    if str(original.source_provider or "").lower() != "gmail":
        raise HTTPException(status_code=409, detail="Re-run is currently supported for Gmail-imported messages only")
    if not original.source_message_id or not original.source_mailbox_id:
        raise HTTPException(status_code=409, detail="This incident does not retain the Gmail message and mailbox identifiers required for reanalysis")

    active_key = (tenant_id, incident_id)
    with _reanalysis_lock:
        existing_job_id = _reanalysis_active.get(active_key)
        if existing_job_id:
            existing = _reanalysis_jobs.get(existing_job_id)
            if existing and existing.get("status") in {"QUEUED", "RUNNING"}:
                return JSONResponse(status_code=202, content={
                    "job_id": existing_job_id, "status": existing["status"],
                    "original_incident_id": incident_id,
                    "status_url": f"/api/v1/incidents/reanalysis-jobs/{existing_job_id}",
                })
        job_id = "RERUN-" + uuid.uuid4().hex[:12].upper()
        _reanalysis_jobs[job_id] = {
            "job_id": job_id, "tenant_id": tenant_id, "original_incident_id": incident_id,
            "status": "QUEUED", "new_incident_id": None, "error": None,
        }
        _reanalysis_active[active_key] = job_id

    def run_reanalysis_job() -> None:
        with _reanalysis_lock:
            job = _reanalysis_jobs.get(job_id)
            if job:
                job["status"] = "RUNNING"
        try:
            fresh = gmail_connector.reanalyze_message(
                tenant_id, original.source_mailbox_id, original.source_message_id)
            record_audit_event(principal, "GMAIL_MESSAGE_REANALYZED", {
                "original_incident_id": incident_id,
                "new_incident_id": fresh.incident_id,
                "source_message_id": original.source_message_id,
                "reanalysis_job_id": job_id,
            })
            with _reanalysis_lock:
                job = _reanalysis_jobs.get(job_id)
                if job:
                    job["status"] = "COMPLETED"
                    job["new_incident_id"] = fresh.incident_id
        except GmailConnectorError as exc:
            with _reanalysis_lock:
                job = _reanalysis_jobs.get(job_id)
                if job:
                    job["status"] = "FAILED"
                    job["error"] = str(exc)
        except Exception as exc:
            logger.exception("Gmail re-analysis job %s failed", job_id)
            with _reanalysis_lock:
                job = _reanalysis_jobs.get(job_id)
                if job:
                    job["status"] = "FAILED"
                    job["error"] = "The re-analysis failed. Check the MailVantas server logs for details."
        finally:
            with _reanalysis_lock:
                _reanalysis_active.pop(active_key, None)

    try:
        _investigation_pool.submit(run_reanalysis_job)
    except RuntimeError:
        with _reanalysis_lock:
            _reanalysis_active.pop(active_key, None)
            _reanalysis_jobs[job_id]["status"] = "FAILED"
            _reanalysis_jobs[job_id]["error"] = "The investigation worker is unavailable."
        raise HTTPException(status_code=503, detail="The investigation worker is unavailable")

    return JSONResponse(status_code=202, content={
        "job_id": job_id, "status": "QUEUED", "original_incident_id": incident_id,
        "status_url": f"/api/v1/incidents/reanalysis-jobs/{job_id}",
    })


@app.get("/api/v1/incidents/reanalysis-jobs/{job_id}")
async def get_reanalysis_job(job_id: str, request: Request):
    """Return the status of a re-analysis job without exposing other tenants' jobs."""
    principal = get_authenticated_principal(request)
    require_any_role(principal, SOC_READ_ROLES, "Gmail re-analysis job status")
    tenant_id = resolve_authorized_tenant(request, principal)
    with _reanalysis_lock:
        job = _reanalysis_jobs.get(job_id)
        if not job or job.get("tenant_id") != tenant_id:
            raise HTTPException(status_code=404, detail="Re-analysis job not found")
        return {key: value for key, value in job.items() if key != "tenant_id"}


@app.get("/api/v1/incidents/{incident_id}/graph")
async def get_incident_graph(incident_id: str, request: Request):
    """Return a tenant-scoped, domain-aggregated evidence graph (never raw URL fan-out)."""
    principal = get_authenticated_principal(request)
    require_any_role(principal, SOC_READ_ROLES, "incident graph access")
    tenant_id = resolve_authorized_tenant(request, principal)
    incident = _incident_or_404(incident_id, tenant_id)
    return build_incident_graph(incident, max_domains=12)


@app.get("/api/v1/incidents/{incident_id}/context")
async def get_incident_context(incident_id: str, request: Request):
    """Compare this Gmail message with earlier investigated messages from the exact sender."""
    principal = get_authenticated_principal(request)
    require_any_role(principal, SOC_READ_ROLES, "incident context access")
    tenant_id = resolve_authorized_tenant(request, principal)
    incident = _incident_or_404(incident_id, tenant_id)
    history = investigation_service.list_incidents(tenant_id=tenant_id, limit=500)
    return build_context_comparison(incident, history)


@app.post("/api/v1/incidents/{incident_id}/status")
async def set_incident_status(incident_id: str, request: Request):
    """Analyst disposition of an incident."""
    principal = get_authenticated_principal(request)
    require_any_role(principal, SOC_READ_ROLES, "incident disposition")
    tenant_id = resolve_authorized_tenant(request, principal)
    _incident_or_404(incident_id, tenant_id)
    body = await request.json()
    status = str(body.get("status", "")).upper()
    if status not in {"TRIAGED", "ESCALATED", "CLOSED", "FALSE_POSITIVE"}:
        raise HTTPException(status_code=400, detail="status must be TRIAGED, ESCALATED, CLOSED or FALSE_POSITIVE")
    rec = investigation_service.update_status(incident_id, tenant_id, status)
    record_audit_event(principal, "SET_INCIDENT_STATUS", {"incident_id": incident_id, "status": status})
    return {"incident_id": incident_id, "status": rec.status}


@app.delete("/api/v1/incidents/{incident_id}")
async def delete_incident(incident_id: str, request: Request):
    """Delete an incident and its related records. Admin access required."""
    principal = get_authenticated_principal(request)
    tenant_id = resolve_authorized_tenant(request, principal)
    require_admin(principal)

    _incident_or_404(incident_id, tenant_id)

    try:
        deleted = investigation_service.delete_incident(incident_id, tenant_id, principal.subject_id)
    except PermissionError:
        raise HTTPException(status_code=404, detail="Incident not found")

    if not deleted:
        raise HTTPException(status_code=404, detail="Incident not found")

    record_audit_event(
        principal,
        "DELETE_INCIDENT",
        {"incident_id": incident_id}
    )

    return {"incident_id": incident_id, "deleted": True}


@app.post("/api/v1/incidents/{incident_id}/restore")
async def restore_incident(incident_id: str, request: Request):
    """Restore a soft-deleted incident. Admin access required."""
    principal = get_authenticated_principal(request)
    tenant_id = resolve_authorized_tenant(request, principal)
    require_admin(principal)

    try:
        restored = investigation_service.restore_incident(
            incident_id, tenant_id, principal.subject_id
        )
    except PermissionError:
        raise HTTPException(status_code=404, detail="Incident not found")

    if not restored:
        raise HTTPException(status_code=404, detail="Incident not found")

    record_audit_event(
        principal,
        "RESTORE_INCIDENT",
        {"incident_id": incident_id}
    )

    return {"incident_id": incident_id, "restored": True}


async def _read_upload(request: Request, file: UploadFile, tenant_id: Optional[str]):
    principal = get_authenticated_principal(request)
    if tenant_id and tenant_id != principal.tenant_id:
        raise HTTPException(status_code=403, detail="Tenant mismatch with authenticated identity.")
    raw_eml = await file.read(MAX_EML_BYTES + 1)
    if not raw_eml:
        raise HTTPException(status_code=400, detail="Empty email payload uploaded.")
    if len(raw_eml) > MAX_EML_BYTES:
        raise HTTPException(status_code=413, detail=f"Email exceeds {MAX_EML_BYTES} bytes.")
    return principal, raw_eml


@app.post("/api/v1/investigations", status_code=202)
async def start_investigation(request: Request, file: UploadFile = File(...), tenant_id: Optional[str] = Form(None)):
    """Starts an investigation in the background and returns at once; follow it live via the events stream."""
    principal, raw_eml = await _read_upload(request, file, tenant_id)
    incident_id = new_incident_id()
    filename = (file.filename or "uploaded_email.eml")[:255]
    with _running_lock:
        _running[incident_id] = principal.tenant_id

    def job():
        try:
            incident = investigation_service.run_investigation(
                tenant_id=principal.tenant_id, raw_eml=raw_eml, autonomy_level=1,
                source_filename=filename, incident_id=incident_id)
            record_audit_event(principal, "INVESTIGATION_COMPLETED", {
                "incident_id": incident_id, "risk_score": incident.overall_risk_score, "severity": incident.severity})
        except Exception as exc:
            logger.error(f"Background investigation {incident_id} failed: {exc}")
            event_manager.publish_event(investigation_id=incident_id, agent_run_id="background", event_type="agent.failed",
                                        message=f"Investigation failed: {exc}", status="FAILED")
        finally:
            with _running_lock:
                _running.pop(incident_id, None)

    asyncio.get_running_loop().run_in_executor(_investigation_pool, job)
    return JSONResponse(status_code=202, content={
        "incident_id": incident_id, "status": "RUNNING",
        "events": f"/api/v1/investigations/{incident_id}/events"})


@app.post("/api/v1/investigate")
async def investigate_email(request: Request, file: UploadFile = File(...), tenant_id: Optional[str] = Form(None)):
    """Synchronous variant: returns the finished incident."""
    principal, raw_eml = await _read_upload(request, file, tenant_id)
    try:
        incident = investigation_service.run_investigation(
            tenant_id=principal.tenant_id, raw_eml=raw_eml, autonomy_level=1,
            source_filename=(file.filename or "uploaded_email.eml")[:255])
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    record_audit_event(principal, "INVESTIGATION_COMPLETED", {
        "incident_id": incident.incident_id, "risk_score": incident.overall_risk_score, "severity": incident.severity})
    return incident.model_dump()


@app.get("/api/v1/investigations/compare")
async def compare_investigations(id_a: str, id_b: str, request: Request):
    principal = get_authenticated_principal(request)
    require_any_role(principal, SOC_READ_ROLES, "investigation comparison")
    tenant_id = resolve_authorized_tenant(request, principal)
    a = _incident_or_404(id_a, tenant_id).model_dump()
    b = _incident_or_404(id_b, tenant_id).model_dump()

    def summary(d):
        return {"id": d["incident_id"], "title": d["title"], "risk_score": d["overall_risk_score"], "severity": d["severity"],
                "evidence_count": len(d["evidence_items"]), "tool_calls": len(d["tool_executions"]),
                "decisions_count": len(d["decision_trace"]), "verdict": d["threat_category"]}

    return {"investigation_a": summary(a), "investigation_b": summary(b),
            "delta": {"risk_difference": round(abs(a["overall_risk_score"] - b["overall_risk_score"]), 1),
                      "different_verdicts": a["severity"] != b["severity"],
                      "evidence_difference": abs(len(a["evidence_items"]) - len(b["evidence_items"]))}}


@app.get("/api/v1/investigations/{incident_id}/events")
async def stream_investigation_events(incident_id: str, request: Request):
    principal = get_authenticated_principal(request)
    require_any_role(principal, SOC_READ_ROLES, "investigation event access")
    tenant_id = resolve_authorized_tenant(request, principal)
    with _running_lock:
        running_tenant = _running.get(incident_id)
    if running_tenant is None:
        _incident_or_404(incident_id, tenant_id)
    elif running_tenant != tenant_id:
        raise HTTPException(status_code=404, detail="Incident not found")

    async def sse():
        async for event in event_manager.subscribe(incident_id, tenant_id=tenant_id):
            if await request.is_disconnected():
                break
            yield ": keepalive\n\n" if event is None else event.to_sse_payload()

    return StreamingResponse(sse(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@app.post("/api/v1/investigations/{incident_id}/replay")
async def replay_investigation(incident_id: str, request: Request):
    principal = get_authenticated_principal(request)
    require_any_role(principal, SOC_READ_ROLES, "investigation replay")
    tenant_id = resolve_authorized_tenant(request, principal)
    _incident_or_404(incident_id, tenant_id)
    return [e.model_dump() for e in event_manager.get_events(incident_id, tenant_id=tenant_id)]


@app.get("/api/v1/trust-score")
async def get_agent_trust_score(request: Request):
    principal = get_authenticated_principal(request)
    tenant_id = resolve_authorized_tenant(request, principal)
    # Aggregate a bounded tenant-wide rolling window; never label one incident as system health.
    incidents = investigation_service.list_incidents(tenant_id=tenant_id, limit=100)
    evidence_count = sum(len(item.evidence_items) for item in incidents)
    claims = [claim.model_dump() for item in incidents for claim in item.claim_evidence_items]
    tools = [tool.model_dump() for item in incidents for tool in item.tool_executions]
    decisions = [decision.model_dump() for item in incidents for decision in item.decision_trace]
    adjustments = sum(len(item.risk_provenance.adjustments) for item in incidents)
    failed = sum(1 for tool in tools if str(tool.get("status", "")).upper() in {"FAILED", "TIMEOUT"})
    result = TrustScoreCalculator.calculate(
        evidence_items_count=evidence_count,
        claims=claims,
        tools_executed=tools,
        decisions=decisions,
        provenance_adjustments_count=adjustments,
        unsupported_claims_count=sum(1 for claim in claims if claim.get("status") == "NOT_SUPPORTED"),
        failed_tools_count=failed,
    )
    return result.model_dump()


# --------------------------------------------------------------------------- #
# Configuration
# --------------------------------------------------------------------------- #
@app.get("/api/v1/integrations")
async def list_integrations(request: Request):
    get_authenticated_principal(request)
    return integration_manager.list_integrations(probe=False)


@app.post("/api/v1/integrations/{integration_id}/health")
async def test_integration_health(integration_id: str, request: Request):
    require_admin(get_authenticated_principal(request))
    try:
        return integration_manager.get(integration_id, probe=True)
    except KeyError:
        raise HTTPException(status_code=404, detail="Unknown integration")


@app.get("/api/v1/planner-settings")
async def get_settings(request: Request):
    principal = get_authenticated_principal(request)
    return get_planner_settings(principal.tenant_id).model_dump()


@app.post("/api/v1/planner-settings")
async def update_settings(request: Request):
    principal = get_authenticated_principal(request)
    require_admin(principal)
    try:
        settings = PlannerSettings(**(await request.json()))
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Invalid planner settings: {exc}")
    save_planner_settings(principal.tenant_id, settings)
    record_audit_event(principal, "UPDATE_PLANNER_SETTINGS", settings.model_dump())
    return settings.model_dump()


# --------------------------------------------------------------------------- #
# Human approval
# --------------------------------------------------------------------------- #
@app.post("/api/v1/approve/{token}")
async def approve_containment(token: str, request: Request):
    principal = get_authenticated_principal(request)
    res = approval_manager.authorize_and_execute(
        tenant_id=principal.tenant_id, token=token, approver_email=principal.subject_id, approver_roles=principal.roles)
    record_audit_event(principal, "APPROVAL_ATTEMPT", {
        "token": token, "tool_name": res.get("tool_name"), "executed": res.get("executed"),
        "success": res.get("success"), "error": res.get("error")})
    if res.get("executed"):
        investigation_service.resolve_approval(principal.tenant_id, token,
                                               "DISPATCHED" if res.get("success") else "DISPATCH_FAILED", principal.subject_id)
    if res.get("success"):
        return {"status": "DISPATCHED", "message": f"Action '{res['tool_name']}' dispatched and confirmed by the connector.",
                "output": res.get("result")}
    err = res.get("error") or "Approval failed."
    is_foreign_token = approval_manager.storage.approval_token_belongs_to_other_tenant(token, principal.tenant_id)
    if is_foreign_token:
        raise HTTPException(status_code=403, detail="Tenant mismatch for approval token")
    if res.get("forbidden"):
        raise HTTPException(status_code=403, detail=err)
    if res.get("executed"):
        # Approval was valid and consumed, but the connector did not confirm the action.
        raise HTTPException(status_code=502, detail={"status": "DISPATCH_FAILED", "message": err, "output": res.get("result")})
    raise HTTPException(status_code=400, detail=err)


@app.post("/api/v1/reject/{token}")
async def reject_containment(token: str, request: Request):
    principal = get_authenticated_principal(request)
    res = approval_manager.reject_action(tenant_id=principal.tenant_id, token=token, approver_email=principal.subject_id)
    if not res.get("success"):
        err = res.get("error", "Invalid approval token")
        is_foreign_token = approval_manager.storage.approval_token_belongs_to_other_tenant(token, principal.tenant_id)
        raise HTTPException(status_code=403 if is_foreign_token else 400, detail=err)
    investigation_service.resolve_approval(principal.tenant_id, token, "REJECTED", principal.subject_id)
    record_audit_event(principal, "REJECTED_CONTAINMENT", {"token": token})
    return {"status": "REJECTED", "message": f"Proposal {token} was rejected."}


@app.post("/api/v1/request-info/{token}")
async def request_more_investigation(token: str, request: Request):
    """Records that the analyst wants more information before deciding; the proposal stays pending."""
    principal = get_authenticated_principal(request)
    stored = approval_manager.storage.get_approval_token(token, principal.tenant_id)
    if not stored:
        if approval_manager.storage.approval_token_belongs_to_other_tenant(token, principal.tenant_id):
            raise HTTPException(status_code=403, detail="Tenant mismatch for approval token")
        raise HTTPException(status_code=400, detail="Invalid or non-pending approval token.")
    if stored.get("status") != "PENDING":
        raise HTTPException(status_code=400, detail="Invalid or non-pending approval token.")
    record_audit_event(principal, "REQUESTED_MORE_INFORMATION", {"token": token, "incident_id": stored.get("incident_id")})
    return {"status": "RECORDED", "message": "Request recorded in the audit log; the proposal remains pending."}


@app.get("/api/v1/audit-logs")
async def get_audit_logs(request: Request):
    principal = get_authenticated_principal(request)
    require_admin(principal)
    tenant_id = resolve_authorized_tenant(request, principal)
    return investigation_service.durable_storage.get_audit_logs(tenant_id=tenant_id, limit=200)


# --------------------------------------------------------------------------- #
# Demo (non-production only)
# --------------------------------------------------------------------------- #
@app.post("/api/v1/demo")
async def run_demo_sample(request: Request):
    principal = get_authenticated_principal(request)
    if is_production_mode() or not prod_manager.allows_fixtures():
        raise HTTPException(status_code=403, detail="Demo fixtures are only available in DEMO or TEST mode.")
    with open(SAMPLE_EML, "rb") as f:
        raw = f.read()
    incident = investigation_service.run_investigation(
        tenant_id=principal.tenant_id, raw_eml=raw, autonomy_level=1, source_filename=os.path.basename(SAMPLE_EML))
    return incident.model_dump()


@app.get("/")
async def root():
    return {"service": "MailVantas API", "docs": "/docs", "health": "/healthz"}
