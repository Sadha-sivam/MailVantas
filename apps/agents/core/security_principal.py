"""
Core Identity & Authentication Abstraction for MailVantas.
Provides fail-closed production-grade AuthenticatedPrincipal extraction,
strict JWT validation, algorithm enforcement, and server-side tenant authority.
"""

import os
import time
import logging
import ipaddress
from urllib.parse import urlsplit
from typing import List, Optional, Dict, Any
from pydantic import BaseModel, Field
import jwt
from fastapi import Request, HTTPException

logger = logging.getLogger("SecurityPrincipal")

JWT_ALGORITHM = "HS256"
RECOGNIZED_ROLES = {"EMPLOYEE", "SOC_ANALYST", "INCIDENT_RESPONDER", "SOC_ADMIN", "ADMIN"}
DEV_FALLBACK_SECRET = "fishingmails-dev-test-secret-minimum-32-chars-long-for-local-testing"
INSECURE_DEV_SECRETS = {
    "",
    "dev-secret",
    "secret",
    "change-me",
    "test",
    "12345678",
    "fishingmails-dev-insecure-test-secret-change-in-production",
    "your-secure-32-byte-secret-key-goes-here-change-in-production",
    "generate-a-unique-32-byte-secret-key-for-your-production-deployment",
    "dev-insecure-test-secret-key-32chars",
    DEV_FALLBACK_SECRET
}


def get_environment() -> str:
    """
    Returns the normalized operating environment:
    'production', 'staging', 'development', or 'test'.
    
    Supports:
    - MAILVANTAS_ENV (primary system variable)
    - ENVIRONMENT (standard operating alias)
    
    SECURITY INVARIANTS:
    1. If both MAILVANTAS_ENV and ENVIRONMENT are provided and conflict, fails closed immediately.
    2. If an invalid or ambiguous environment string is provided, fails closed immediately.
    3. If neither is configured, defaults deterministically to 'production' (fail-closed default).
    """
    f_env = os.environ.get("MAILVANTAS_ENV", "").strip().lower()
    g_env = os.environ.get("ENVIRONMENT", "").strip().lower()

    valid_modes = {"production", "staging", "development", "test"}

    if f_env and g_env:
        if f_env != g_env:
            raise RuntimeError(
                f"FATAL SECURITY CONFIGURATION ERROR: Conflicting environment selectors: "
                f"MAILVANTAS_ENV='{f_env}' vs ENVIRONMENT='{g_env}'. Failing closed."
            )
        resolved = f_env
    else:
        resolved = f_env or g_env

    if resolved:
        if resolved not in valid_modes:
            raise RuntimeError(
                f"FATAL SECURITY CONFIGURATION ERROR: Invalid or ambiguous operating environment '{resolved}'. "
                f"Must be one of {valid_modes}. Failing closed."
            )
        return resolved

    # Check ProductionManager fallback if available
    try:
        from apps.agents.core.production_manager import ProductionManager, PlatformMode
        pm = ProductionManager.get_instance()
        if pm.current_mode == PlatformMode.DEVELOPMENT:
            return "development"
        elif pm.current_mode == PlatformMode.TEST:
            return "test"
    except Exception:
        pass

    return "production"



def is_local_single_user_mode() -> bool:
    """Enable passwordless local desktop mode only in development/test environments.

    This removes the separate MailVantas JWT ceremony for a single-user local install;
    it does not remove Google OAuth or Gmail token encryption.
    """
    mode = os.environ.get("MAILVANTAS_ACCESS_MODE", "token").strip().lower()
    if mode not in {"token", "local"}:
        raise RuntimeError("MAILVANTAS_ACCESS_MODE must be 'token' or 'local'.")
    if mode == "local" and get_environment() not in {"development", "test"}:
        raise RuntimeError("Passwordless local access is available only in development/test mode.")
    return mode == "local"


def is_loopback_request(request: Request) -> bool:
    """Require a loopback peer and loopback Host to prevent LAN/public access and DNS rebinding."""
    host_header = request.headers.get("host", "")
    try:
        hostname = (urlsplit("//" + host_header).hostname or "").lower().rstrip(".")
    except ValueError:
        return False
    if hostname not in {"localhost", "127.0.0.1", "::1"}:
        return False
    peer_host = getattr(getattr(request, "client", None), "host", "")
    try:
        return ipaddress.ip_address(str(peer_host).split("%", 1)[0]).is_loopback
    except ValueError:
        return False


def is_trusted_local_browser_request(request: Request) -> bool:
    """Require loopback plus an explicit trusted browser Origin (CSRF guard)."""
    if not is_loopback_request(request):
        return False
    origin = request.headers.get("origin", "")
    if not origin:
        return False
    allowed = {
        value.strip().rstrip("/")
        for value in (os.environ.get("MAILVANTAS_LOCAL_ORIGINS", "").strip()
                      or "http://localhost:3000,http://127.0.0.1:3000").split(",")
        if value.strip()
    }
    return origin.rstrip("/") in allowed


def is_production_mode() -> bool:
    """Returns True if running in production or staging mode."""
    return get_environment() in ("production", "staging")


def is_local_auth_fallback_enabled() -> bool:
    """
    Determines if local unauthenticated fallback to 'local_analyst' is permitted.
    
    STRICT SECURITY INVARIANTS:
    1. NEVER permitted in PRODUCTION or STAGING mode under any circumstances.
    2. If MAILVANTAS_ALLOW_LOCAL_AUTH_FALLBACK is set in production/staging,
       raises RuntimeError (fails closed at boot/call time).
    3. In DEVELOPMENT or TEST mode, fallback is disabled by default and requires
       explicit MAILVANTAS_ALLOW_LOCAL_AUTH_FALLBACK='true'.
    """
    raw_fallback = os.environ.get("MAILVANTAS_ALLOW_LOCAL_AUTH_FALLBACK", "").strip().lower()
    fallback_requested = raw_fallback in ("true", "1", "yes")

    if is_production_mode():
        if fallback_requested:
            raise RuntimeError(
                f"FATAL SECURITY CONFIGURATION ERROR: MAILVANTAS_ALLOW_LOCAL_AUTH_FALLBACK is enabled, "
                f"but operating environment is '{get_environment()}'. Local authentication fallback "
                f"is strictly forbidden in production and staging environments. Failing closed."
            )
        return False

    return fallback_requested


def get_jwt_secret_key() -> str:
    """
    Retrieves and validates the JWT signing secret.
    
    In PRODUCTION / STAGING:
    - Must be explicitly set via MAILVANTAS_AUTH_SECRET.
    - Must NOT be empty or an insecure default.
    - Must be at least 32 characters long.
    - If missing or insecure, raises RuntimeError (fail closed).
    
    In DEVELOPMENT / TEST:
    - Defaults to a development testing secret if unset.
    """
    secret = os.environ.get("MAILVANTAS_AUTH_SECRET", "").strip()

    if is_production_mode():
        if not secret or secret in INSECURE_DEV_SECRETS or len(secret) < 32:
            raise RuntimeError(
                f"FATAL SECURITY CONFIGURATION ERROR: MAILVANTAS_AUTH_SECRET must be explicitly set "
                f"to a cryptographically secure key of at least 32 characters in '{get_environment()}' mode. "
                f"Refusing to operate with insecure or missing authentication secret."
            )
        return secret

    if not secret:
        return DEV_FALLBACK_SECRET
    return secret


class AuthenticatedPrincipal(BaseModel):
    subject_id: str
    tenant_id: str
    roles: List[str] = Field(default_factory=list)
    token_id: Optional[str] = None
    is_service: bool = False

    def has_role(self, required_role: str) -> bool:
        return required_role in self.roles or "ADMIN" in self.roles or "SOC_ADMIN" in self.roles


def create_principal_token(
    subject_id: str,
    tenant_id: str,
    roles: Optional[List[str]] = None,
    expires_in_seconds: int = 86400,
    secret_key: Optional[str] = None
) -> str:
    """
    Generates a cryptographically signed JWT token for an authenticated principal.
    Strictly signs using HS256 algorithm with explicit sub, tenant_id, iat, and exp.
    """
    if not isinstance(roles, list) or not roles:
        raise ValueError("An explicit non-empty list of recognized roles is required")
    if any(not isinstance(role, str) or role not in RECOGNIZED_ROLES for role in roles):
        raise ValueError("Token contains an unrecognized role")
    normalized_roles = list(dict.fromkeys(roles))
    now = time.time()
    payload = {
        "sub": subject_id,
        "tenant_id": tenant_id,
        "roles": normalized_roles,
        "iat": now,
        "exp": now + expires_in_seconds
    }
    key = secret_key or get_jwt_secret_key()
    return jwt.encode(payload, key, algorithm=JWT_ALGORITHM)


def get_authenticated_principal(request: Request) -> AuthenticatedPrincipal:
    """
    Extracts and cryptographically verifies the caller's identity.
    
    FAIL-CLOSED ENFORCEMENT:
    1. In explicit local single-user mode, tokenless requests are accepted only from a loopback peer,
       loopback Host, and exact configured dashboard Origin. A local principal is derived server-side.
    2. Outside that mode, no Authorization header:
       - If legacy development fallback is explicitly enabled, resolves to local_analyst.
       - Otherwise raises HTTP 401 Unauthorized.
    2. Malformed Authorization header (not starting with 'Bearer '):
       - Raises HTTP 401 Unauthorized.
    3. Empty token:
       - Raises HTTP 401 Unauthorized.
    4. JWT verification:
       - Mandatory signature verification.
       - Algorithm strictly pinned to HS256 (prevents algorithm confusion attacks like 'none' or 'RS256').
       - Mandatory expiration check (exp).
       - Mandatory subject claim (sub).
       - Mandatory tenant claim (tenant_id).
       - Any verification failure raises HTTP 401 Unauthorized.
    5. Roles parsed strictly from verified claims.
    """
    # In local mode, the loopback boundary applies to token and tokenless calls alike.
    local_mode = is_local_single_user_mode()
    if local_mode and not is_loopback_request(request):
        raise HTTPException(status_code=403, detail="Local MailVantas API is restricted to loopback clients.")

    auth_header = request.headers.get("Authorization")

    if not auth_header:
        if is_local_single_user_mode():
            if not is_trusted_local_browser_request(request):
                raise HTTPException(
                    status_code=403,
                    detail="Local mode accepts browser requests only from the configured localhost dashboard origin.",
                )
            tenant_id = (os.environ.get("DEFAULT_TENANT_ID", "").strip() or "tenant-dev")
            logger.info("[LOCAL SESSION] Local single-user principal accepted for tenant '%s'.", tenant_id)
            return AuthenticatedPrincipal(
                subject_id="local_analyst",
                tenant_id=tenant_id,
                roles=["SOC_ANALYST", "INCIDENT_RESPONDER", "SOC_ADMIN", "ADMIN"],
            )
        if is_local_auth_fallback_enabled():
            logger.warning(
                "[SECURITY AUDIT] Unauthenticated request permitted via EXPLICIT development fallback. "
                "Identity: 'local_analyst' bound to configured default tenant."
            )
            return AuthenticatedPrincipal(
                subject_id="local_analyst",
                tenant_id=(os.environ.get("DEFAULT_TENANT_ID", "").strip() or "tenant-dev"),
                roles=["SOC_ANALYST", "INCIDENT_RESPONDER"]
            )
        raise HTTPException(
            status_code=401,
            detail="Authentication required: Missing Authorization header."
        )

    if not auth_header.startswith("Bearer "):
        raise HTTPException(
            status_code=401,
            detail="Authentication failed: Authorization header must use 'Bearer <token>' scheme."
        )

    raw_token = auth_header.split(" ", 1)[1].strip()
    if not raw_token:
        raise HTTPException(
            status_code=401,
            detail="Authentication failed: Empty Bearer token."
        )

    secret = get_jwt_secret_key()
    try:
        payload = jwt.decode(
            raw_token,
            secret,
            algorithms=[JWT_ALGORITHM],
            options={
                "require": ["exp", "sub", "tenant_id", "roles"],
                "verify_exp": True,
                "verify_signature": True,
            }
        )
    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=401,
            detail="Authentication failed: JWT token has expired."
        )
    except jwt.InvalidSignatureError:
        raise HTTPException(
            status_code=401,
            detail="Authentication failed: Invalid JWT signature."
        )
    except jwt.InvalidAlgorithmError:
        raise HTTPException(
            status_code=401,
            detail="Authentication failed: Unsupported or forbidden JWT algorithm."
        )
    except jwt.MissingRequiredClaimError as err:
        raise HTTPException(
            status_code=401,
            detail=f"Authentication failed: Missing required claim ({err})."
        )
    except jwt.DecodeError:
        raise HTTPException(
            status_code=401,
            detail="Authentication failed: Malformed or unparseable JWT."
        )
    except jwt.PyJWTError as err:
        logger.warning(f"JWT verification failed: {err}")
        raise HTTPException(
            status_code=401,
            detail=f"Authentication failed: {str(err)}"
        )

    sub = payload.get("sub")
    tenant_id = payload.get("tenant_id")
    roles = payload.get("roles")
    if not isinstance(roles, list) or not roles:
        raise HTTPException(status_code=403, detail="Authentication failed: token must contain a non-empty role list.")
    if any(not isinstance(role, str) or role not in RECOGNIZED_ROLES for role in roles):
        raise HTTPException(status_code=403, detail="Authentication failed: token contains an unrecognized role.")

    return AuthenticatedPrincipal(
        subject_id=sub,
        tenant_id=tenant_id,
        roles=roles
    )


def resolve_authorized_tenant(
    request: Request,
    principal: AuthenticatedPrincipal
) -> str:
    """
    Enforces server-side tenant authority:
    The authorized tenant is strictly derived from principal.tenant_id.
    Client-supplied X-Tenant-ID / tenant_id query parameters are treated ONLY
    as a consistency check. If the client requests a foreign tenant, access is DENIED (HTTP 403).
    """
    authorized_tenant_id = principal.tenant_id

    requested_tenant = (
        request.headers.get("X-Tenant-ID") or
        request.query_params.get("tenant_id")
    )

    if requested_tenant and requested_tenant != authorized_tenant_id:
        logger.warning(
            f"Tenant spoofing attempt blocked: Principal '{principal.subject_id}' "
            f"(Tenant: '{authorized_tenant_id}') requested unauthorized Tenant '{requested_tenant}'."
        )
        raise HTTPException(
            status_code=403,
            detail=f"Access Denied: Authenticated identity '{principal.subject_id}' belongs to tenant '{authorized_tenant_id}', not '{requested_tenant}'."
        )

    return authorized_tenant_id
