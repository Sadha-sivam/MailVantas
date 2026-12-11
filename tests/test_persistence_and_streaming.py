"""Durable persistence across restarts and SSE replay/termination."""

import asyncio

import pytest

from fastapi.testclient import TestClient

from apps.server import app
from apps.agents.core.durable_storage import DurableStorage
from apps.agents.core.event_system import EventStreamManager
from apps.agents.core.security_principal import create_principal_token
from apps.agents.investigation_service import InvestigationService

SAMPLE = "packages/email_parser/samples/synthetic_cve_2023_35636_rendering_exploit.eml"
HEADERS = {"Authorization": "Bearer " + create_principal_token("alice", "tenant-persist", ["SOC_ANALYST"])}


def _investigate():
    with open(SAMPLE, "rb") as f:
        return InvestigationService().run_investigation("tenant-persist", f.read())


def test_incident_survives_a_fresh_storage_and_service():
    inc = _investigate()
    fresh_storage = DurableStorage(DurableStorage.get_instance().db_path)  # new connection, as after a restart
    assert fresh_storage.get_incident(inc.incident_id, "tenant-persist")["incident_id"] == inc.incident_id
    assert len(fresh_storage.get_evidence_for_incident(inc.incident_id, "tenant-persist")) == len(inc.evidence_items)
    token = inc.pending_approvals[0]["approval_token"]
    assert fresh_storage.get_approval_token(token, "tenant-persist")["status"] == "PENDING"
    assert fresh_storage.load_investigation_state(inc.incident_id, "tenant-persist") is not None


def test_status_changes_are_persisted():
    inc = _investigate()
    client = TestClient(app)
    r = client.post(f"/api/v1/incidents/{inc.incident_id}/status", headers=HEADERS, json={"status": "FALSE_POSITIVE"})
    assert r.status_code == 200
    assert DurableStorage.get_instance().get_incident(inc.incident_id, "tenant-persist")["status"] == "FALSE_POSITIVE"


def test_events_replay_from_storage_after_buffer_is_released():
    inc = _investigate()
    manager = EventStreamManager.get_instance()
    assert inc.incident_id not in manager._investigation_events  # released after persistence
    events = manager.get_events(inc.incident_id, tenant_id="tenant-persist")
    types = [e.event_type for e in events]
    assert types[0] == "agent.started" and "agent.completed" in types
    assert "agent.proposal.created" in types


def test_sse_stream_replays_and_closes_for_a_finished_investigation():
    inc = _investigate()
    client = TestClient(app)
    with client.stream("GET", f"/api/v1/investigations/{inc.incident_id}/events", headers=HEADERS) as r:
        assert r.status_code == 200
        body = "".join(r.iter_text())  # returns only because the server ends the stream
    assert "event: agent.started" in body
    assert "event: agent.proposal.created" in body
    assert body.rstrip().count("event: agent.completed") == 1


def test_subscriber_receives_live_events_then_terminates():
    manager = EventStreamManager.get_instance()

    async def scenario():
        received = []

        async def consume():
            async for ev in manager.subscribe("live-test", heartbeat_seconds=0.05, max_seconds=5):
                if ev is not None:
                    received.append(ev.event_type)

        task = asyncio.create_task(consume())
        await asyncio.sleep(0.05)
        manager.publish_event(investigation_id="live-test", agent_run_id="r", event_type="agent.started", message="start")
        manager.publish_event(investigation_id="live-test", agent_run_id="r", event_type="agent.completed", message="done")
        await asyncio.wait_for(task, timeout=2)
        return received

    assert asyncio.run(scenario()) == ["agent.started", "agent.completed"]


def test_child_records_are_isolated_between_tenants():
    inc = _investigate()
    storage = DurableStorage.get_instance()
    other_tenant = "tenant-other"

    # The legitimate tenant can read its own child records.
    assert storage.get_evidence_for_incident(
        inc.incident_id, "tenant-persist"
    ) is not None
    assert storage.get_events(
        inc.incident_id, "tenant-persist"
    )

    # Another tenant cannot read or write any child-record category.
    with pytest.raises(PermissionError):
        storage.get_evidence_for_incident(inc.incident_id, other_tenant)

    with pytest.raises(PermissionError):
        storage.save_evidence_batch(
            inc.incident_id, other_tenant,
            [{"evidence_id": "cross-tenant-evidence", "value": "test"}],
        )

    with pytest.raises(PermissionError):
        storage.save_decisions_batch(
            inc.incident_id, other_tenant,
            [{"decision_id": "cross-tenant-decision", "decision": "test"}],
        )

    with pytest.raises(PermissionError):
        storage.save_tool_executions_batch(
            inc.incident_id, other_tenant,
            [{"execution_id": "cross-tenant-execution", "tool_name": "test"}],
        )

    with pytest.raises(PermissionError):
        storage.save_event(
            {
                "event_id": "cross-tenant-event",
                "investigation_id": inc.incident_id,
                "event_type": "agent.info",
                "message": "unauthorized",
            },
            other_tenant,
        )

    with pytest.raises(PermissionError):
        storage.get_events(inc.incident_id, other_tenant)


def test_incident_delete_restore_lifecycle():
    service = InvestigationService()
    inc = service.run_investigation(
        "tenant-restore",
        open(SAMPLE, "rb").read()
    )
    storage = DurableStorage.get_instance()

    # Incident initially exists.
    assert service.get_incident(
        inc.incident_id, "tenant-restore"
    ) is not None

    # Delete incident.
    assert service.delete_incident(
        inc.incident_id, "tenant-restore", "analyst-alice"
    ) is True

    # Deleted incident must not be retrievable.
    assert storage.get_incident(
        inc.incident_id, "tenant-restore"
    ) is None

    # Another tenant must not be able to restore it.
    assert storage.restore_incident(
        inc.incident_id, "tenant-other", "unauthorized-user"
    ) is False

    # Original tenant restores it.
    assert service.restore_incident(
        inc.incident_id, "tenant-restore", "analyst-alice"
    ) is True

    # Incident is available again.
    restored = service.get_incident(
        inc.incident_id, "tenant-restore"
    )
    assert restored is not None
    assert restored.incident_id == inc.incident_id

    # Verify restoration audit metadata.
    row = storage._get_connection().execute(
        """
        SELECT deleted_at, deleted_by, restored_at, restored_by
        FROM incidents
        WHERE incident_id = ? AND tenant_id = ?
        """,
        (inc.incident_id, "tenant-restore")
    ).fetchone()

    assert row["deleted_at"] is None
    assert row["deleted_by"] is None
    assert row["restored_at"] is not None
    assert row["restored_by"] == "analyst-alice"


def test_incident_cannot_be_restored_twice():
    service = InvestigationService()
    inc = service.run_investigation(
        "tenant-restore",
        open(SAMPLE, "rb").read()
    )

    assert service.delete_incident(
        inc.incident_id, "tenant-restore", "analyst-alice"
    ) is True

    assert service.restore_incident(
        inc.incident_id, "tenant-restore", "analyst-alice"
    ) is True

    # Already restored: second restoration must fail.
    assert service.restore_incident(
        inc.incident_id, "tenant-restore", "analyst-alice"
    ) is False
