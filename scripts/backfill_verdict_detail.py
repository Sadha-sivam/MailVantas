#!/usr/bin/env python3
"""Backfill verdict_detail from retained state; dry-run unless --apply is supplied."""
from __future__ import annotations
import argparse
from datetime import datetime, timezone
from pathlib import Path
import sqlite3
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
try:
    from dotenv import load_dotenv
    load_dotenv(ROOT / ".env")
except Exception:
    pass

from apps.agents.core.durable_storage import DurableStorage
from apps.agents.core.investigation_state import InvestigationState
from apps.agents.core.verdict_engine import compute_verdict
from apps.agents.investigation_service import _verdict_detail_payload


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tenant_id", help="Tenant whose incidents should be examined")
    parser.add_argument("--apply", action="store_true", help="Write results; default is dry-run")
    args = parser.parse_args()
    if not args.tenant_id.strip():
        parser.error("tenant_id must not be empty")

    storage = DurableStorage.get_instance()
    records = storage.list_incidents(args.tenant_id, limit=None)
    updates = []
    no_state = mismatch = existing = failed = 0
    for record in records:
        incident_id = record.get("incident_id", "")
        if record.get("verdict_detail"):
            existing += 1
            continue
        try:
            state_data = storage.load_investigation_state(incident_id, args.tenant_id)
            if not state_data:
                no_state += 1
                continue
            state = InvestigationState.model_validate(state_data)
            calculated = compute_verdict(state)
            stored_verdict = str(record.get("verdict", "")).upper()
            if calculated.verdict != stored_verdict:
                mismatch += 1
                print(f"[SKIP] {incident_id}: current engine={calculated.verdict}; stored={stored_verdict}.")
                continue
            updated = dict(record)
            updated["verdict_detail"] = _verdict_detail_payload(calculated)
            updates.append(updated)
        except Exception as exc:
            failed += 1
            print(f"[SKIP] {incident_id}: reconstruction failed ({type(exc).__name__}).")

    print(f"Tenant: {args.tenant_id}")
    print(f"Incidents scanned: {len(records)}")
    print(f"Eligible: {len(updates)}")
    print(f"Skipped (already populated): {existing}")
    print(f"Skipped (no retained investigation state): {no_state}")
    print(f"Skipped (recomputed verdict differs): {mismatch}")
    print(f"Skipped (reconstruction error): {failed}")
    if not args.apply:
        print("[DRY RUN] No database records changed. Add --apply only after reviewing the counts.")
        return 0
    if not updates:
        print("[OK] Nothing to update.")
        return 0

    db_path = Path(storage.db_path)
    backup_path = db_path.with_name(db_path.name + ".before_verdict_detail_" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + ".bak")
    source = sqlite3.connect(str(db_path))
    target = sqlite3.connect(str(backup_path))
    try:
        source.backup(target)
    finally:
        target.close()
        source.close()
    print(f"[BACKUP] SQLite backup created: {backup_path}")

    for record in updates:
        # The original verdict and all existing fields are preserved.
        storage.save_incident(record)
    print(f"[DONE] Added verdict_detail to {len(updates)} incident(s). Stored verdicts were not changed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
