"""Tenant-scoped, read-only Gmail OAuth and message ingestion connector.

Tokens are encrypted at rest with AES-256-GCM. OAuth state is signed and
single-use. Provider messages are converted to RFC 822 bytes and submitted to
the existing provider-neutral ingestion service.
"""
from __future__ import annotations

import base64
import datetime as dt
import os
import secrets
import time
import threading
from typing import Any, Dict, Optional, List, Set
from urllib.parse import urlencode

import jwt
import requests
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from apps.agents.core.security_principal import get_jwt_secret_key
from apps.agents.ingestion.gmail_adapter import GmailPubSubAdapter

GOOGLE_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
GMAIL_API = "https://gmail.googleapis.com/gmail/v1"
GMAIL_SCOPES = "https://www.googleapis.com/auth/gmail.readonly https://www.googleapis.com/auth/userinfo.email"
TOKEN_SETTING = "gmail_oauth_tokens_v1"
REVOCATION_SETTING = "gmail_oauth_revocation_pending_v1"
STATE_PREFIX = "gmail_oauth_state_v1:"
PRIMARY_QUERY = "in:inbox category:primary"
PRIMARY_IMPORT_SCOPE = "primary_latest_100_v1"


class GmailConnectorError(RuntimeError):
    """Safe, user-facing Gmail connector error."""


class GmailOAuthConnector:
    def __init__(self, storage: Any, ingestion_service: Any, http: Any = requests):
        self.storage = storage
        self.ingestion_service = ingestion_service
        self.http = http
        self.adapter = GmailPubSubAdapter()
        # Prevent overlapping syncs within this API process. Message IDs are
        # persisted after each successful handoff so retries remain idempotent.
        self._sync_lock = threading.RLock()

    @staticmethod
    def _config() -> Dict[str, str]:
        names = {
            "client_id": "GOOGLE_CLIENT_ID",
            "client_secret": "GOOGLE_CLIENT_SECRET",
            "redirect_uri": "GMAIL_REDIRECT_URI",
            "encryption_key": "MAILVANTAS_TOKEN_ENCRYPTION_KEY",
        }
        values = {key: os.getenv(env, "").strip() for key, env in names.items()}
        missing = [env for key, env in names.items() if not values[key]]
        if missing:
            raise GmailConnectorError("Gmail connector is not configured. Missing: " + ", ".join(missing))
        # Fail before redirecting to Google if the at-rest encryption key is malformed.
        GmailOAuthConnector._encryption_key(values["encryption_key"])
        return values

    @staticmethod
    def _encryption_key(encoded: str) -> bytes:
        try:
            if len(encoded) == 64:
                key = bytes.fromhex(encoded)
            else:
                key = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
        except Exception as exc:
            raise GmailConnectorError("MAILVANTAS_TOKEN_ENCRYPTION_KEY must be base64url or 64-character hex encoding of 32 bytes") from exc
        if len(key) != 32:
            raise GmailConnectorError("MAILVANTAS_TOKEN_ENCRYPTION_KEY must decode to exactly 32 bytes")
        return key

    def _encrypt(self, payload: Dict[str, Any]) -> Dict[str, str]:
        key = self._encryption_key(self._config()["encryption_key"])
        nonce = secrets.token_bytes(12)
        plaintext = __import__("json").dumps(payload, separators=(",", ":")).encode()
        ciphertext = AESGCM(key).encrypt(nonce, plaintext, b"mailvantas:gmail:tokens:v1")
        return {"version": "1", "nonce": base64.urlsafe_b64encode(nonce).decode(),
                "ciphertext": base64.urlsafe_b64encode(ciphertext).decode()}

    def _decrypt(self, envelope: Dict[str, str]) -> Dict[str, Any]:
        key = self._encryption_key(self._config()["encryption_key"])
        try:
            nonce = base64.urlsafe_b64decode(envelope["nonce"])
            ciphertext = base64.urlsafe_b64decode(envelope["ciphertext"])
            plaintext = AESGCM(key).decrypt(nonce, ciphertext, b"mailvantas:gmail:tokens:v1")
            return __import__("json").loads(plaintext.decode())
        except Exception as exc:
            raise GmailConnectorError("Stored Gmail credentials could not be decrypted; check the token-encryption key") from exc

    def create_authorization(self, tenant_id: str, subject_id: str) -> Dict[str, str]:
        config = self._config()
        nonce = secrets.token_urlsafe(32)
        expires = int(time.time()) + 600
        self.storage.set_setting(tenant_id, STATE_PREFIX + nonce, {
            "subject_id": subject_id, "expires_at": expires, "used": False
        })
        state = jwt.encode({"purpose": "gmail_oauth", "tenant_id": tenant_id,
                            "subject_id": subject_id, "nonce": nonce, "exp": expires},
                           get_jwt_secret_key(), algorithm="HS256")
        params = {
            "client_id": config["client_id"], "redirect_uri": config["redirect_uri"],
            "response_type": "code", "scope": GMAIL_SCOPES, "access_type": "offline",
            "prompt": "consent", "include_granted_scopes": "true", "state": state,
        }
        return {"authorization_url": GOOGLE_AUTH_URL + "?" + urlencode(params), "expires_in": "600"}

    def _decode_state(self, state: str) -> Dict[str, Any]:
        try:
            claims = jwt.decode(state, get_jwt_secret_key(), algorithms=["HS256"],
                                options={"require": ["exp", "purpose", "tenant_id", "subject_id", "nonce"]})
        except jwt.PyJWTError as exc:
            raise GmailConnectorError("Invalid or expired Gmail OAuth state") from exc
        if claims.get("purpose") != "gmail_oauth":
            raise GmailConnectorError("Invalid Gmail OAuth state purpose")
        tenant_id, nonce = claims["tenant_id"], claims["nonce"]
        key = STATE_PREFIX + nonce
        stored = self.storage.get_setting(tenant_id, key)
        if not stored or stored.get("used") or stored.get("subject_id") != claims["subject_id"] or stored.get("expires_at", 0) < time.time():
            raise GmailConnectorError("Gmail OAuth state was already used or has expired")
        # Mark before exchanging the code to prevent replay, including on failed exchange.
        self.storage.set_setting(tenant_id, key, {"used": True, "expires_at": stored.get("expires_at")})
        return claims

    def complete_authorization(self, code: str, state: str) -> Dict[str, str]:
        claims = self._decode_state(state)
        config = self._config()
        try:
            response = self.http.post(GOOGLE_TOKEN_URL, data={
                "code": code, "client_id": config["client_id"], "client_secret": config["client_secret"],
                "redirect_uri": config["redirect_uri"], "grant_type": "authorization_code",
            }, timeout=20)
        except requests.RequestException as exc:
            raise GmailConnectorError("Could not reach Google's OAuth token service") from exc
        if response.status_code != 200:
            raise GmailConnectorError("Google rejected the OAuth authorization-code exchange")
        token_data = response.json()
        old_envelope = self.storage.get_setting(claims["tenant_id"], TOKEN_SETTING)
        refresh_token = token_data.get("refresh_token")
        if not refresh_token and old_envelope:
            refresh_token = self._decrypt(old_envelope).get("refresh_token")
        if not refresh_token:
            raise GmailConnectorError("Google did not return a refresh token. Revoke the existing app grant and reconnect with consent.")
        access_token = token_data.get("access_token")
        if not access_token:
            raise GmailConnectorError("Google OAuth response did not contain an access token")
        profile = self._gmail_get(access_token, "/users/me/profile")
        now = int(time.time())
        token_record = {
            "access_token": access_token, "refresh_token": refresh_token,
            "expires_at": now + int(token_data.get("expires_in", 3600)) - 60,
            "token_type": token_data.get("token_type", "Bearer"),
            "email_address": profile.get("emailAddress", ""),
            "subject_id": claims["subject_id"], "connected_at": dt.datetime.now(dt.timezone.utc).isoformat(),
            "processed_ids": [],
        }
        self.storage.set_setting(claims["tenant_id"], TOKEN_SETTING, self._encrypt(token_record))
        return {"status": "CONNECTED", "email_address": token_record["email_address"]}

    def _gmail_get(self, access_token: str, path: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        try:
            response = self.http.get(GMAIL_API + path, headers={"Authorization": "Bearer " + access_token},
                                     params=params, timeout=25)
        except requests.RequestException as exc:
            raise GmailConnectorError("Could not reach the Gmail API") from exc
        if response.status_code == 401:
            raise GmailConnectorError("Gmail access token was rejected")
        if response.status_code >= 400:
            raise GmailConnectorError("Gmail API request failed (HTTP " + str(response.status_code) + ")")
        return response.json()

    def _load_tokens(self, tenant_id: str) -> Dict[str, Any]:
        envelope = self.storage.get_setting(tenant_id, TOKEN_SETTING)
        if not envelope:
            raise GmailConnectorError("No Gmail mailbox is connected for this tenant")
        return self._decrypt(envelope)

    def _save_tokens(self, tenant_id: str, tokens: Dict[str, Any]) -> None:
        self.storage.set_setting(tenant_id, TOKEN_SETTING, self._encrypt(tokens))

    def _valid_access_token(self, tenant_id: str, tokens: Dict[str, Any]) -> str:
        if tokens.get("expires_at", 0) > time.time():
            return tokens["access_token"]
        config = self._config()
        try:
            response = self.http.post(GOOGLE_TOKEN_URL, data={
                "client_id": config["client_id"], "client_secret": config["client_secret"],
                "refresh_token": tokens["refresh_token"], "grant_type": "refresh_token",
            }, timeout=20)
        except requests.RequestException as exc:
            raise GmailConnectorError("Could not reach Google's OAuth token service for refresh") from exc
        if response.status_code != 200:
            raise GmailConnectorError("Gmail token refresh failed; reconnect the mailbox")
        refreshed = response.json()
        if not refreshed.get("access_token"):
            raise GmailConnectorError("Google token refresh response did not contain an access token")
        tokens["access_token"] = refreshed["access_token"]
        tokens["expires_at"] = int(time.time()) + int(refreshed.get("expires_in", 3600)) - 60
        self._save_tokens(tenant_id, tokens)
        return tokens["access_token"]

    def mailbox_status(self, tenant_id: str) -> Dict[str, Any]:
        envelope = self.storage.get_setting(tenant_id, TOKEN_SETTING)
        if not envelope:
            pending = self.storage.get_setting(tenant_id, REVOCATION_SETTING)
            return {"status": "NOT_CONNECTED", "provider": "gmail", "revocation_pending": bool(pending)}
        tokens = self._decrypt(envelope)
        list_message_ids = getattr(self.storage, "list_gmail_message_ids", None)
        legacy_ids = set(tokens.get("processed_ids", []))
        if callable(list_message_ids):
            processed_count = len(set(list_message_ids(
                tenant_id, tokens.get("email_address", "")
            )) | legacy_ids)
        else:
            processed_count = len(legacy_ids)
        return {"status": "CONNECTED", "provider": "gmail", "email_address": tokens.get("email_address"),
                "last_sync_at": tokens.get("last_sync_at"),
                "processed_message_count": processed_count,
                "monitoring": bool(tokens.get("history_id")),
                "revocation_pending": bool(self.storage.get_setting(tenant_id, REVOCATION_SETTING)),
                "sync_mode": "HISTORY" if tokens.get("history_id") else "INITIAL_SYNC_PENDING"}

    def connected_tenants(self) -> List[str]:
        """Discover connected mailboxes for the startup reconciliation worker."""
        list_settings = getattr(self.storage, "list_settings_by_key", None)
        if not callable(list_settings):
            return []
        return [tenant for tenant, envelope in list_settings(TOKEN_SETTING)
                if isinstance(envelope, dict) and envelope.get("ciphertext")]

    def _save_processed_id(self, tenant_id: str, tokens: Dict[str, Any], message_id: str) -> None:
        processed = set(tokens.get("processed_ids", []))
        processed.add(message_id)
        # Keep the complete idempotency ledger; truncating it can re-ingest old
        # messages when Gmail replays an old history range after a restart.
        tokens["processed_ids"] = sorted(processed)
        self._save_tokens(tenant_id, tokens)

    def _reconcile_existing_gmail_incident(self, tenant_id: str, mailbox_id: str,
                                           message_id: str, claim_already_owned: bool = False) -> Optional[str]:
        """Repair the Gmail ledger when the incident was saved before a crash."""
        find_incident = getattr(self.storage, "find_gmail_incident_id", None)
        finish = getattr(self.storage, "finish_gmail_message", None)
        if not callable(find_incident) or not callable(finish):
            return None
        incident_id = find_incident(tenant_id, mailbox_id, message_id)
        if not incident_id:
            return None

        get_status = getattr(self.storage, "get_gmail_message_status", None)
        state = get_status(tenant_id, mailbox_id, message_id) if callable(get_status) else None
        if state in {"INGESTED", "IGNORED"}:
            return incident_id

        if claim_already_owned:
            finish(tenant_id, mailbox_id, message_id, "INGESTED", incident_id)
            return incident_id

        claim = getattr(self.storage, "claim_gmail_message", None)
        if callable(claim):
            # The persisted incident proves that the ingestion handoff completed,
            # even if its previous worker died before completing the ledger row.
            claim(tenant_id, mailbox_id, message_id)
            finish(tenant_id, mailbox_id, message_id, "INGESTED", incident_id)
        return incident_id

    def _reconcile_legacy_processed_ids(self, tenant_id: str, tokens: Dict[str, Any]) -> int:
        """Backfill durable ledger rows for messages processed by older connector versions."""
        mailbox_id = str(tokens.get("email_address") or "")
        if not mailbox_id:
            return 0
        reconciled = 0
        for message_id in set(tokens.get("processed_ids", [])):
            if self._reconcile_existing_gmail_incident(tenant_id, mailbox_id, message_id):
                reconciled += 1
        return reconciled

    @staticmethod
    def _gmail_received_at(message: Dict[str, Any]) -> Optional[str]:
        value = message.get("internalDate")
        if value is None:
            return None
        try:
            return dt.datetime.fromtimestamp(int(value) / 1000.0, tz=dt.timezone.utc).isoformat()
        except (TypeError, ValueError, OverflowError, OSError):
            return None

    def _backfill_received_at(self, tenant_id: str, mailbox_id: str,
                              message_id: str, received_at: Optional[str]) -> None:
        """Update stored chronology without rerunning the investigation engine."""
        if not received_at:
            return
        list_incidents = getattr(self.storage, "list_incidents", None)
        if not callable(list_incidents):
            return
        for incident in list_incidents(tenant_id, limit=None):
            if (incident.get("source_provider") == "gmail"
                    and incident.get("source_mailbox_id") == mailbox_id
                    and incident.get("source_message_id") == message_id):
                if incident.get("received_at") != received_at:
                    incident["received_at"] = received_at
                    self.storage.save_incident(incident)
                return

    def _backfill_missing_gmail_received_times(self, tenant_id: str, access_token: str,
                                               mailbox_id: str) -> int:
        """Backfill only legacy Gmail rows; subsequent syncs do not refetch dated rows."""
        list_incidents = getattr(self.storage, "list_incidents", None)
        if not callable(list_incidents):
            return 0
        records = [r for r in list_incidents(tenant_id, limit=None)
                   if r.get("source_provider") == "gmail"
                   and r.get("source_mailbox_id") == mailbox_id
                   and r.get("source_message_id") and not r.get("received_at")]
        updated = 0
        for record in records[:100]:
            message_id = str(record["source_message_id"])
            metadata = self._gmail_get(access_token, "/users/me/messages/" + message_id,
                                       {"format": "metadata"})
            received_at = self._gmail_received_at(metadata)
            if received_at:
                record["received_at"] = received_at
                self.storage.save_incident(record)
                updated += 1
        return updated

    def _ingest_message(self, tenant_id: str, access_token: str, tokens: Dict[str, Any],
                        message_id: str, thread_id: Optional[str] = None) -> Dict[str, Any]:
        mailbox_id = str(tokens.get("email_address") or "")
        legacy_processed = set(tokens.get("processed_ids", []))
        if message_id in legacy_processed:
            metadata = self._gmail_get(access_token, "/users/me/messages/" + message_id,
                                       {"format": "metadata"})
            self._backfill_received_at(tenant_id, mailbox_id, message_id,
                                       self._gmail_received_at(metadata))
            existing_id = self._reconcile_existing_gmail_incident(
                tenant_id, mailbox_id, message_id
            )
            if existing_id:
                return {"message_id": message_id, "incident_id": existing_id,
                        "status": "SKIPPED_DUPLICATE"}
            return {"message_id": message_id, "status": "SKIPPED_DUPLICATE"}

        claim = getattr(self.storage, "claim_gmail_message", None)
        finish = getattr(self.storage, "finish_gmail_message", None)
        fail = getattr(self.storage, "fail_gmail_message", None)
        durable_claim = callable(claim) and callable(finish) and callable(fail)
        if durable_claim and not claim(tenant_id, mailbox_id, message_id):
            existing_id = self._reconcile_existing_gmail_incident(
                tenant_id, mailbox_id, message_id
            )
            if existing_id:
                return {"message_id": message_id, "incident_id": existing_id,
                        "status": "SKIPPED_DUPLICATE"}
            get_status = getattr(self.storage, "get_gmail_message_status", None)
            state = get_status(tenant_id, mailbox_id, message_id) if callable(get_status) else "PENDING"
            status = "SKIPPED_DUPLICATE" if state in {"INGESTED", "IGNORED"} else "SKIPPED_PENDING"
            if status == "SKIPPED_DUPLICATE":
                metadata = self._gmail_get(access_token, "/users/me/messages/" + message_id,
                                           {"format": "metadata"})
                self._backfill_received_at(tenant_id, mailbox_id, message_id,
                                           self._gmail_received_at(metadata))
            return {"message_id": message_id, "status": status}

        if durable_claim:
            existing_id = self._reconcile_existing_gmail_incident(
                tenant_id, mailbox_id, message_id, claim_already_owned=True
            )
            if existing_id:
                return {"message_id": message_id, "incident_id": existing_id,
                        "status": "SKIPPED_DUPLICATE"}

        try:
            raw_message = self._gmail_get(
                access_token, "/users/me/messages/" + message_id, {"format": "raw"}
            )
            labels = set(raw_message.get("labelIds") or [])
            # Primary is Gmail's CATEGORY_PERSONAL system label.
            # Require both Primary and Inbox; fail closed if labels are absent.
            if ("INBOX" not in labels or "CATEGORY_PERSONAL" not in labels
                    or {"SENT", "SPAM", "TRASH"}.intersection(labels)):
                if durable_claim:
                    finish(tenant_id, mailbox_id, message_id, "IGNORED")
                else:
                    self._save_processed_id(tenant_id, tokens, message_id)
                return {"message_id": message_id, "status": "SKIPPED_NOT_PRIMARY"}

            raw_eml = self.adapter.decode_raw_message_bytes(raw_message.get("raw", ""))
            if not raw_eml:
                raise GmailConnectorError(
                    "Gmail returned an empty raw message; the history cursor was not advanced"
                )
            received_at = self._gmail_received_at(raw_message)
            incident = self.ingestion_service.ingest_email(
                tenant_id=tenant_id, raw_eml=raw_eml, provider="gmail",
                ingestion_source="mailbox_sync", mailbox_id=mailbox_id,
                message_id=message_id, thread_id=raw_message.get("threadId") or thread_id,
                source_filename="gmail-" + message_id[:80] + ".eml", autonomy_level=1,
                received_at=received_at,
            )
            if durable_claim:
                finish(tenant_id, mailbox_id, message_id, "INGESTED", incident.incident_id)
            else:
                self._save_processed_id(tenant_id, tokens, message_id)
            return {"message_id": message_id, "incident_id": incident.incident_id,
                    "status": "INGESTED"}
        except Exception:
            if durable_claim:
                fail(tenant_id, mailbox_id, message_id)
            raise

    def reanalyze_message(self, tenant_id: str, mailbox_id: str, message_id: str):
        """Fetch one previously ingested Gmail message and run a fresh investigation.

        This intentionally bypasses sync deduplication/processed-ID state. It does
        not mutate Gmail labels, delete history, or reset the mailbox sync cursor.
        """
        if not isinstance(message_id, str) or not message_id.strip() or len(message_id) > 512:
            raise GmailConnectorError("A valid Gmail message ID is required")
        with self._sync_lock:
            tokens = self._load_tokens(tenant_id)
            connected_mailbox = str(tokens.get("email_address") or "").strip().lower()
            requested_mailbox = str(mailbox_id or "").strip().lower()
            if not connected_mailbox or requested_mailbox != connected_mailbox:
                raise GmailConnectorError("The incident mailbox does not match the connected Gmail account")
            access_token = self._valid_access_token(tenant_id, tokens)
            raw_message = self._gmail_get(
                access_token,
                "/users/me/messages/" + message_id,
                {"format": "raw"},
            )
            labels = set(raw_message.get("labelIds") or [])
            if {"SPAM", "TRASH", "SENT"}.intersection(labels):
                raise GmailConnectorError("This message is no longer eligible for inbox investigation")
            raw_eml = self.adapter.decode_raw_message_bytes(raw_message.get("raw", ""))
            if not raw_eml:
                raise GmailConnectorError("Gmail returned an empty message; no new investigation was created")
            return self.ingestion_service.ingest_email(
                tenant_id=tenant_id,
                raw_eml=raw_eml,
                provider="gmail",
                ingestion_source="manual_reanalysis",
                mailbox_id=connected_mailbox,
                message_id=message_id,
                thread_id=raw_message.get("threadId"),
                source_filename="gmail-reanalysis-" + message_id[:80] + ".eml",
                autonomy_level=1,
                received_at=self._gmail_received_at(raw_message),
            )

    def _backfill_inbox_page(self, tenant_id: str, access_token: str, tokens: Dict[str, Any],
                             max_results: int = 100, query: str = PRIMARY_QUERY) -> Dict[str, Any]:
        """Import only the newest Primary inbox page; never page into older mail."""
        if tokens.get("inbox_backfill_complete"):
            return {"status": "COMPLETED", "mode": "INBOX_BACKFILL", "complete": True,
                    "has_more": False, "listed": 0, "ingested": 0, "skipped": 0, "results": []}

        first_page = not tokens.get("inbox_backfill_completed_at")

        # Capture a History baseline before listing messages. Preserve an
        # existing cursor so arrivals during the import are caught up afterward.
        if not tokens.get("inbox_backfill_started_at"):
            baseline = str(tokens.get("history_id") or "")
            if not baseline:
                profile = self._gmail_get(access_token, "/users/me/profile")
                baseline = str(profile.get("historyId") or "")
            if not baseline:
                raise GmailConnectorError(
                    "Gmail did not provide a history cursor; Primary import cannot safely start"
                )
            tokens["history_id"] = baseline
            tokens["inbox_backfill_started_at"] = dt.datetime.now(dt.timezone.utc).isoformat()
            self._save_tokens(tenant_id, tokens)

        tokens["inbox_backfill_query"] = PRIMARY_QUERY
        params: Dict[str, Any] = {
            "maxResults": min(max_results, 100),
            "q": PRIMARY_QUERY,
        }
        # Deliberately do not send or follow pageToken. This is exactly one
        # newest-results page, not a historical mailbox backfill.
        listing = self._gmail_get(access_token, "/users/me/messages", params)
        messages = listing.get("messages", []) or []
        results = []

        pending_ids = list(tokens.get("gmail_pending_message_ids") or [])
        pending_set = set(pending_ids)

        for item in messages:
            message_id = item.get("id")
            if not message_id:
                continue
            try:
                result = self._ingest_message(
                    tenant_id, access_token, tokens, message_id, item.get("threadId")
                )
            except Exception as exc:
                # A single malformed/unavailable message must not abort the
                # remaining latest-100 import. Persist the ID before moving on.
                result = {
                    "message_id": message_id,
                    "status": "RETRYABLE_FAILURE",
                    "reason": f"Transient message processing failure ({type(exc).__name__}); queued for retry.",
                }
            results.append(result)
            if result.get("status") in {"SKIPPED_PENDING", "RETRYABLE_FAILURE"} and message_id not in pending_set:
                pending_ids.append(message_id)
                pending_set.add(message_id)
                tokens["gmail_pending_message_ids"] = pending_ids
                self._save_tokens(tenant_id, tokens)

        tokens["gmail_pending_message_ids"] = pending_ids
        # A fetched page is not a completed backfill while any listed message
        # remains retryable/pending. A later run retries and re-evaluates it.
        retryable = any(r.get("status") in {"SKIPPED_PENDING", "RETRYABLE_FAILURE"} for r in results)
        complete = not retryable and not pending_ids
        tokens["inbox_backfill_complete"] = complete
        if complete:
            tokens.pop("inbox_backfill_page_token", None)
            tokens["inbox_backfill_completed_at"] = dt.datetime.now(dt.timezone.utc).isoformat()
        else:
            tokens.pop("inbox_backfill_completed_at", None)
        tokens["last_sync_at"] = dt.datetime.now(dt.timezone.utc).isoformat()
        self._save_tokens(tenant_id, tokens)

        return {
            "status": "COMPLETED" if complete else "PARTIAL",
            "mode": "INITIAL" if first_page else "INBOX_BACKFILL",
            "complete": complete,
            "has_more": not complete,
            "mailbox": tokens.get("email_address"),
            "listed": len(messages),
            "ingested": sum(r["status"] == "INGESTED" for r in results),
            "skipped": sum(r["status"].startswith("SKIPPED") for r in results),
            "duplicates": sum(r["status"] == "SKIPPED_DUPLICATE" for r in results),
            "failed": sum(r["status"] == "RETRYABLE_FAILURE" for r in results),
            "pending": len(pending_ids),
            "results": results,
        }

    def _initial_sync(self, tenant_id: str, access_token: str, tokens: Dict[str, Any],
                      max_results: int, query: str) -> Dict[str, Any]:
        return self._backfill_inbox_page(
            tenant_id, access_token, tokens, max_results, PRIMARY_QUERY
        )

    def _history_sync(self, tenant_id: str, access_token: str, tokens: Dict[str, Any]) -> Dict[str, Any]:
        start_history_id = str(tokens.get("history_id") or "")
        if not start_history_id:
            return self._initial_sync(
                tenant_id, access_token, tokens, 100, PRIMARY_QUERY
            )

        params: Dict[str, Any] = {
            "startHistoryId": start_history_id,
            "historyTypes": "messageAdded",
        }
        message_refs: Dict[str, Optional[str]] = {}
        next_page = None
        latest_history_id = start_history_id

        try:
            while True:
                if next_page:
                    params["pageToken"] = next_page
                page = self._gmail_get(access_token, "/users/me/history", params)
                latest_history_id = str(page.get("historyId") or latest_history_id)
                for history in page.get("history", []) or []:
                    for added in history.get("messagesAdded", []) or []:
                        message = added.get("message", {})
                        message_id = message.get("id")
                        if message_id:
                            message_refs[message_id] = message.get("threadId")
                next_page = page.get("nextPageToken")
                if not next_page:
                    break
        except GmailConnectorError as exc:
            if "HTTP 404" not in str(exc):
                raise
            # An expired cursor requires a new baseline. The next import is
            # still limited to the newest Primary page.
            tokens["history_id"] = None
            tokens["inbox_backfill_complete"] = False
            tokens.pop("inbox_backfill_completed_at", None)
            tokens.pop("inbox_backfill_started_at", None)
            tokens.pop("inbox_backfill_page_token", None)
            tokens["inbox_backfill_query"] = PRIMARY_QUERY
            self._save_tokens(tenant_id, tokens)
            return self._backfill_inbox_page(
                tenant_id, access_token, tokens, 100, PRIMARY_QUERY
            )

        results = []
        pending_ids = list(tokens.get("gmail_pending_message_ids") or [])
        pending_set = set(pending_ids)

        for message_id, thread_id in message_refs.items():
            try:
                result = self._ingest_message(
                    tenant_id, access_token, tokens, message_id, thread_id
                )
            except Exception as exc:
                result = {
                    "message_id": message_id,
                    "status": "RETRYABLE_FAILURE",
                    "reason": f"Transient message processing failure ({type(exc).__name__}); queued for retry.",
                }
            results.append(result)
            if result.get("status") in {"SKIPPED_PENDING", "RETRYABLE_FAILURE"} and message_id not in pending_set:
                pending_ids.append(message_id)
                pending_set.add(message_id)
                tokens["gmail_pending_message_ids"] = pending_ids
                # Keep the pending ID durable even if a later event fails.
                self._save_tokens(tenant_id, tokens)

        tokens["gmail_pending_message_ids"] = pending_ids
        tokens["history_id"] = latest_history_id
        tokens["last_sync_at"] = dt.datetime.now(dt.timezone.utc).isoformat()
        self._save_tokens(tenant_id, tokens)

        return {
            "status": "COMPLETED",
            "mode": "INCREMENTAL",
            "provider": "gmail",
            "mailbox": tokens.get("email_address"),
            "listed": len(message_refs),
            "ingested": sum(r["status"] == "INGESTED" for r in results),
            "skipped": sum(r["status"].startswith("SKIPPED") for r in results),
            "duplicates": sum(r["status"] == "SKIPPED_DUPLICATE" for r in results),
            "failed": sum(r["status"] == "RETRYABLE_FAILURE" for r in results),
            "pending": len(pending_ids),
            "results": results,
        }

    def _retry_pending_messages(self, tenant_id: str, access_token: str,
                                tokens: Dict[str, Any]) -> Dict[str, int]:
        """Retry queued message IDs without blocking normal mailbox synchronization."""
        pending_ids = list(dict.fromkeys(
            str(value) for value in (tokens.get("gmail_pending_message_ids") or []) if value
        ))
        remaining = []
        ingested = 0

        for message_id in pending_ids:
            try:
                result = self._ingest_message(
                    tenant_id, access_token, tokens, message_id
                )
            except Exception:
                # Keep the ID for the next scheduled retry.
                remaining.append(message_id)
                continue

            if result.get("status") == "SKIPPED_PENDING":
                remaining.append(message_id)
            elif result.get("status") == "INGESTED":
                ingested += 1

        if remaining != pending_ids:
            tokens["gmail_pending_message_ids"] = remaining
            self._save_tokens(tenant_id, tokens)

        return {"retried": ingested, "pending": len(remaining)}

    def sync_mailbox(self, tenant_id: str, max_results: int = 100,
                     query: str = PRIMARY_QUERY) -> Dict[str, Any]:
        if not 1 <= max_results <= 100:
            raise GmailConnectorError("max_results must be between 1 and 100")

        with self._sync_lock:
            tokens = self._load_tokens(tenant_id)
            access_token = self._valid_access_token(tenant_id, tokens)

            # One-time migration from the former all-inbox pagination scope.
            # Do not clear history_id, processed_ids, pending IDs or incidents.
            if tokens.get("gmail_import_scope") != PRIMARY_IMPORT_SCOPE:
                tokens["gmail_import_scope"] = PRIMARY_IMPORT_SCOPE
                tokens["inbox_backfill_complete"] = False
                tokens["inbox_backfill_started_at"] = None
                tokens["inbox_backfill_query"] = PRIMARY_QUERY
                tokens.pop("inbox_backfill_page_token", None)
                tokens.pop("inbox_backfill_completed_at", None)
                self._save_tokens(tenant_id, tokens)

            self._reconcile_legacy_processed_ids(tenant_id, tokens)

            # Retry previous pending messages before collecting new History events.
            retry_result = self._retry_pending_messages(
                tenant_id, access_token, tokens
            )

            if not tokens.get("inbox_backfill_complete"):
                result = self._backfill_inbox_page(
                    tenant_id, access_token, tokens, max_results, PRIMARY_QUERY
                )
                if result.get("complete"):
                    incremental = self._history_sync(tenant_id, access_token, tokens)
                    result["history_sync"] = incremental
                    result["listed"] += incremental.get("listed", 0)
                    result["ingested"] += incremental.get("ingested", 0)
                    result["skipped"] += incremental.get("skipped", 0)
                    result["pending"] = len(tokens.get("gmail_pending_message_ids") or [])
                    if incremental.get("mode") == "INBOX_BACKFILL":
                        result["complete"] = bool(incremental.get("complete"))
                        result["has_more"] = not result["complete"]
            else:
                result = self._history_sync(tenant_id, access_token, tokens)

            result["pending_retries"] = retry_result["retried"]
            result["pending_messages"] = len(
                tokens.get("gmail_pending_message_ids") or []
            )
            result["received_timestamps_backfilled"] = (
                self._backfill_missing_gmail_received_times(
                    tenant_id, access_token, str(tokens.get("email_address") or "")
                )
            )
            return result

    def _revoke_refresh_token(self, refresh_token: str) -> bool:
        try:
            response = self.http.post("https://oauth2.googleapis.com/revoke",
                                      params={"token": refresh_token}, timeout=15)
            return 200 <= int(response.status_code) < 300
        except Exception:
            return False

    def retry_pending_revocations(self) -> Dict[str, int]:
        """Retry remote OAuth revocation without restoring mailbox connectivity."""
        list_settings = getattr(self.storage, "list_settings_by_key", None)
        if not callable(list_settings):
            return {"pending": 0, "revoked": 0}
        pending = [(tenant_id, envelope) for tenant_id, envelope in list_settings(REVOCATION_SETTING)
                   if isinstance(envelope, dict) and envelope.get("ciphertext")]
        revoked = 0
        for tenant_id, envelope in pending:
            try:
                tokens = self._decrypt(envelope)
                if self._revoke_refresh_token(str(tokens.get("refresh_token") or "")):
                    self.storage.set_setting(tenant_id, REVOCATION_SETTING, None)
                    revoked += 1
            except Exception:
                # Keep the encrypted pending record for the next retry.
                continue
        return {"pending": max(0, len(pending) - revoked), "revoked": revoked}

    def disconnect(self, tenant_id: str) -> bool:
        envelope = self.storage.get_setting(tenant_id, TOKEN_SETTING)
        if not envelope:
            return False
        tokens = self._decrypt(envelope)
        refresh_token = str(tokens.get("refresh_token") or "")
        if refresh_token and not self._revoke_refresh_token(refresh_token):
            # Retain only an encrypted revocation payload; remove active credentials
            # immediately so local disconnect takes effect even if Google is offline.
            self.storage.set_setting(tenant_id, REVOCATION_SETTING, self._encrypt(tokens))
        else:
            self.storage.set_setting(tenant_id, REVOCATION_SETTING, None)
        self.storage.set_setting(tenant_id, TOKEN_SETTING, None)
        return True
