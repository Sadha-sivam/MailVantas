from apps.agents.investigation_service import (
    ComprehensiveIncidentRecord,
    InvestigationService,
    _incident_received_sort_key,
)


def _record(incident_id, received_at, created_at):
    return {
        "incident_id": incident_id,
        "tenant_id": "tenant-a",
        "title": incident_id,
        "severity": "LOW",
        "overall_risk_score": 0,
        "confidence": 0,
        "target_identity": "analyst@example.com",
        "mail_platform": "Gmail",
        "exposure_status": "Unknown",
        "interaction_required": "NONE",
        "source_provider": "gmail",
        "received_at": received_at,
        "created_at": created_at,
    }


def test_incident_sort_prefers_gmail_received_time_over_processing_time():
    newest_received = ComprehensiveIncidentRecord(**_record(
        "newest", "2026-12-01T10:00:00+00:00", "2026-12-01T10:01:00+00:00"
    ))
    older_received = ComprehensiveIncidentRecord(**_record(
        "older", "2026-11-30T10:00:00+00:00", "2026-12-01T10:02:00+00:00"
    ))
    assert _incident_received_sort_key(newest_received) > _incident_received_sort_key(older_received)


def test_list_incidents_sorts_all_rows_before_applying_limit():
    class Storage:
        def __init__(self):
            self.requested_limit = "not-called"

        def list_incidents(self, tenant_id, limit=None):
            self.requested_limit = limit
            # Simulate SQL created_at DESC order, which is not Gmail receive order.
            return [
                _record("processed-last-but-old", "2026-11-29T10:00:00+00:00", "2026-12-01T10:03:00+00:00"),
                _record("gmail-newest", "2026-12-01T10:00:00+00:00", "2026-12-01T10:01:00+00:00"),
                _record("gmail-middle", "2026-11-30T10:00:00+00:00", "2026-12-01T10:02:00+00:00"),
            ]

    service = object.__new__(InvestigationService)
    service.storage = Storage()
    service._incidents_map = {}
    rows = service.list_incidents("tenant-a", limit=2)
    assert service.storage.requested_limit is None
    assert [row.incident_id for row in rows] == ["gmail-newest", "gmail-middle"]
