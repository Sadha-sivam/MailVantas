"""Provider-neutral handoff from mailbox adapters to the investigation engine.

Provider adapters are responsible for authentication, notification handling and
retrieving RFC 822 bytes. This service validates the common payload and delegates
all analysis to the existing InvestigationService.
"""

from __future__ import annotations

from typing import Optional, Protocol


class InvestigationRunner(Protocol):
    def run_investigation(
        self,
        tenant_id: str,
        raw_eml: bytes,
        autonomy_level: int = 1,
        source_filename: str = "inbound_email.eml",
        incident_id: Optional[str] = None,
        source_provider: Optional[str] = None,
        source_mailbox_id: Optional[str] = None,
        source_message_id: Optional[str] = None,
        source_thread_id: Optional[str] = None,
        ingestion_source: str = "manual_upload",
        received_at: Optional[str] = None,
    ):
        ...


class ProviderNeutralIngestionService:
    """Validate and submit raw email bytes through the shared investigation engine."""

    SUPPORTED_PROVIDERS = {"gmail", "microsoft365", "yahoo", "imap", "manual", "api"}
    SUPPORTED_SOURCES = {"mailbox_sync", "webhook", "manual_upload", "manual_reanalysis", "api"}

    def __init__(self, investigation_service: InvestigationRunner, max_message_bytes: int = 25 * 1024 * 1024):
        if max_message_bytes <= 0:
            raise ValueError("max_message_bytes must be positive")
        self.investigation_service = investigation_service
        self.max_message_bytes = max_message_bytes

    def ingest_email(
        self,
        *,
        tenant_id: str,
        raw_eml: bytes,
        provider: str,
        ingestion_source: str = "mailbox_sync",
        mailbox_id: Optional[str] = None,
        message_id: Optional[str] = None,
        thread_id: Optional[str] = None,
        source_filename: str = "inbound_email.eml",
        autonomy_level: int = 1,
        received_at: Optional[str] = None,
    ):
        """Submit one RFC 822 message; tenant identity must come from trusted auth context."""
        if not isinstance(tenant_id, str) or not tenant_id.strip():
            raise ValueError("A trusted tenant_id is required")
        if not isinstance(raw_eml, bytes) or not raw_eml:
            raise ValueError("raw_eml must be non-empty bytes")
        if len(raw_eml) > self.max_message_bytes:
            raise ValueError(f"Email exceeds maximum size of {self.max_message_bytes} bytes")

        normalized_provider = (provider or "").strip().lower()
        if normalized_provider not in self.SUPPORTED_PROVIDERS:
            raise ValueError(f"Unsupported email provider: {provider}")
        if ingestion_source not in self.SUPPORTED_SOURCES:
            raise ValueError(f"Unsupported ingestion source: {ingestion_source}")
        if autonomy_level not in (1, 2, 3):
            raise ValueError("autonomy_level must be 1, 2, or 3")

        return self.investigation_service.run_investigation(
            tenant_id=tenant_id.strip(),
            raw_eml=raw_eml,
            autonomy_level=autonomy_level,
            source_filename=(source_filename or "inbound_email.eml")[:255],
            source_provider=normalized_provider,
            source_mailbox_id=mailbox_id,
            source_message_id=message_id,
            source_thread_id=thread_id,
            ingestion_source=ingestion_source,
            received_at=received_at,
        )
