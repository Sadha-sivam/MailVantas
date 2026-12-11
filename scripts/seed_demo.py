#!/usr/bin/env python3
"""Seed a small offline-friendly demo set into the configured local tenant."""
from __future__ import annotations
import argparse
import os
import sys
from pathlib import Path
from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
load_dotenv(ROOT / '.env', override=False)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--tenant', default=os.getenv('DEFAULT_TENANT_ID', 'tenant-dev'))
    args = parser.parse_args()
    from apps.agents.investigation_service import InvestigationService

    service = InvestigationService()
    fixtures = [
        ('01_benign_auth_pass.eml', 'tests/fixtures/corpus/01_benign_auth_pass.eml'),
        ('06_rtlo_subject.eml', 'tests/fixtures/corpus/06_rtlo_subject.eml'),
        ('09_monikerlink_cve_2024_21413.eml', 'tests/fixtures/corpus/09_monikerlink_cve_2024_21413.eml'),
    ]
    existing = {item.subject for item in service.list_incidents(args.tenant, limit=500)}
    created = 0
    for label, relative in fixtures:
        path = ROOT / relative
        if not path.is_file():
            print(f'SKIP: demo fixture missing: {relative}')
            continue
        raw = path.read_bytes()
        from email import message_from_bytes
        subject = str(message_from_bytes(raw).get('Subject', 'No Subject'))
        if subject in existing:
            continue
        incident = service.run_investigation(
            tenant_id=args.tenant, raw_eml=raw, autonomy_level=1,
            source_filename=f'demo-{label}', ingestion_source='demo_seed',
        )
        existing.add(subject)
        created += 1
        print(f"Seeded {incident.incident_id}: {incident.verdict} — {incident.subject[:70]}")
    print(f'Demo seed complete: {created} new incident(s) for tenant {args.tenant}.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
