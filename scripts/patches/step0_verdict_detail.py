#!/usr/bin/env python3
"""Persist the verdict engine's detail in incident records (MailVantas v3)."""
from __future__ import annotations
from datetime import datetime, timezone
from pathlib import Path
import shutil

ROOT = Path.cwd()
service = ROOT / "apps/agents/investigation_service.py"
types = ROOT / "apps/web/src/lib/api/types.ts"
if not service.is_file() or not types.is_file():
    print("[FAIL] Run from the MailVantas project root (apps/ and packages/ must be here).")
    raise SystemExit(2)

changes = []
contents = {service: service.read_text(encoding="utf-8"), types: types.read_text(encoding="utf-8")}

def plan(path: Path, old: str, new: str, label: str) -> None:
    current = contents[path]
    if new in current:
        print(f"[OK] Already applied: {label}")
        return
    count = current.count(old)
    if count != 1:
        raise RuntimeError(f"{label}: expected exactly one source anchor, found {count}; no files changed.")
    contents[path] = current.replace(old, new, 1)
    changes.append((path, label))

try:
    plan(
        service,
        'logger = logging.getLogger("InvestigationService")\n\n\n',
        '''logger = logging.getLogger("InvestigationService")


def _verdict_detail_payload(verdict: EmailVerdict) -> Dict[str, Any]:
    """Serialize engine explanation fields without changing the computed verdict."""
    return {
        "coverage": verdict.coverage,
        "inconclusive_reasons": verdict.inconclusive_reasons,
        "recommended_action": verdict.recommended_action,
        "recommended_action_reason": verdict.recommended_action_reason,
        "user_summary": verdict.user_summary,
        "skipped_checks": verdict.skipped_checks,
    }


''',
        "add verdict-detail serializer",
    )
    plan(
        service,
        '    verdict: str = "BENIGN"  # BENIGN, SUSPICIOUS, MALICIOUS, INCONCLUSIVE\n',
        '    verdict: str = "BENIGN"  # BENIGN, SUSPICIOUS, MALICIOUS, INCONCLUSIVE\n'
        '    verdict_detail: Dict[str, Any] = Field(default_factory=dict)\n',
        "add persisted verdict_detail field",
    )
    plan(
        service,
        '            verdict=verdict.verdict,\n',
        '            verdict=verdict.verdict,\n'
        '            verdict_detail=_verdict_detail_payload(verdict),\n',
        "copy engine detail into each incident record",
    )
    plan(
        types,
        "  verdict?: 'BENIGN' | 'SUSPICIOUS' | 'MALICIOUS' | 'INCONCLUSIVE' | string | null;\n",
        "  verdict?: 'BENIGN' | 'SUSPICIOUS' | 'MALICIOUS' | 'INCONCLUSIVE' | string | null;\n"
        "  verdict_detail?: {\n"
        "    coverage?: { overall_percent?: number; areas?: Record<string, { status?: string; percent?: number; reason?: string }> };\n"
        "    inconclusive_reasons?: Array<{ code: string; message: string }>;\n"
        "    recommended_action?: string;\n"
        "    recommended_action_reason?: string;\n"
        "    user_summary?: string;\n"
        "    skipped_checks?: string[];\n"
        "  } | null;\n",
        "add verdict_detail frontend type",
    )
    plan(
        types,
        "  source_message_id?: string | null;\n",
        "  source_message_id?: string | null;\n  source_thread_id?: string | null;\n",
        "expose source_thread_id in frontend type",
    )
except Exception as exc:
    print(f"[FAIL] {exc}")
    raise SystemExit(1)

# All anchors have been validated before any source file is changed.
backup_dir = ROOT / ".patch_backups" / ("step0_" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ"))
for path in sorted({p for p, _ in changes}, key=str):
    target = backup_dir / path.relative_to(ROOT)
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(path, target)
for path in sorted({p for p, _ in changes}, key=str):
    path.write_text(contents[path], encoding="utf-8")
for path, label in changes:
    print(f"[PATCHED] {label}: {path.relative_to(ROOT)}")

# Add a focused contract test only if it does not already exist.
test_path = ROOT / "tests/test_verdict_detail_contract.py"
if not test_path.exists():
    test_path.parent.mkdir(parents=True, exist_ok=True)
    test_path.write_text('''from apps.agents.core.verdict_engine import EmailVerdict
from apps.agents.investigation_service import ComprehensiveIncidentRecord, _verdict_detail_payload


def test_verdict_detail_payload_preserves_engine_explanation():
    verdict = EmailVerdict(
        coverage={"overall_percent": 60.0, "areas": {"identity": {"status": "PARTIAL", "percent": 0.0}}},
        inconclusive_reasons=[{"code": "COVERAGE_BELOW_THRESHOLD", "message": "Coverage was 60%."}],
        recommended_action="WAIT_FOR_RECHECK",
        recommended_action_reason="A required check did not complete.",
        user_summary="The investigation could not reach a conclusion.",
        skipped_checks=["URL reputation: not configured"],
    )
    payload = _verdict_detail_payload(verdict)
    assert payload["coverage"]["overall_percent"] == 60.0
    assert payload["inconclusive_reasons"][0]["code"] == "COVERAGE_BELOW_THRESHOLD"
    assert payload["recommended_action"] == "WAIT_FOR_RECHECK"
    assert payload["skipped_checks"] == ["URL reputation: not configured"]


def test_incident_record_serializes_verdict_detail():
    payload = {
        "coverage": {"overall_percent": 80.0, "areas": {}},
        "inconclusive_reasons": [],
        "recommended_action": "NO_ACTION_NEEDED",
        "recommended_action_reason": "No further action is indicated by recorded checks.",
        "user_summary": "No threat indicators were found in completed checks.",
        "skipped_checks": [],
    }
    record = ComprehensiveIncidentRecord.model_construct(verdict_detail=payload)
    assert record.model_dump()["verdict_detail"] == payload
''', encoding="utf-8")
    print("[ADDED] tests/test_verdict_detail_contract.py")
else:
    print("[SKIP] tests/test_verdict_detail_contract.py already exists; left untouched.")

if changes:
    print(f"[BACKUP] Original files: {backup_dir.relative_to(ROOT)}")
else:
    print("[OK] All source changes were already applied.")
print("[NEXT] Run the focused pytest command in README_TERMINAL.md.")
