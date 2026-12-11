#!/usr/bin/env python3
"""Limit Selected Email context to email views and make it compact (MailVantas v3)."""
from __future__ import annotations
from datetime import datetime, timezone
from pathlib import Path
import shutil

ROOT = Path.cwd()
page = ROOT / "apps/web/src/app/page.tsx"
component = ROOT / "apps/web/src/components/SelectedEmailContext.tsx"
types = ROOT / "apps/web/src/lib/api/types.ts"
if not page.is_file() or not component.is_file() or not types.is_file():
    print("[FAIL] Run from the MailVantas project root.")
    raise SystemExit(2)

page_text = page.read_text(encoding="utf-8")
types_text = types.read_text(encoding="utf-8")
old_block = '''        {selectedIncident && (
          <SelectedEmailContext
            incident={selectedIncident}
            activeView={activeNav}
            onNavigate={(view) => setActiveNav(view)}
            onOpenDetails={() => setDetailModalOpen(true)}
          />
        )}
'''
new_block = '''        {selectedIncident && ['triage', 'stream', 'graph', 'surface'].includes(activeNav) && (
          <SelectedEmailContext
            incident={selectedIncident}
            onClearSelection={() => {
              setSelectedIncident(null);
              setActiveNav('triage');
            }}
            onOpenDetails={() => setDetailModalOpen(true)}
          />
        )}
'''
if new_block in page_text:
    page_changed = False
elif page_text.count(old_block) == 1:
    page_text = page_text.replace(old_block, new_block, 1)
    page_changed = True
else:
    print(f"[FAIL] SelectedEmailContext render anchor expected once, found {page_text.count(old_block)}. No files changed.")
    raise SystemExit(1)

new_component = '''import React from 'react';
import { ComprehensiveIncidentRecord } from '@/lib/api/types';

interface Props {
  incident: ComprehensiveIncidentRecord;
  onClearSelection: () => void;
  onOpenDetails: () => void;
}

function verdictLabel(verdict: string) {
  switch (verdict) {
    case 'BENIGN': return 'No threat indicators found in completed checks';
    case 'SUSPICIOUS': return 'Needs review';
    case 'MALICIOUS': return 'Malicious indicators found';
    default: return 'Could not verify';
  }
}

export function SelectedEmailContext({ incident, onClearSelection, onOpenDetails }: Props) {
  const verdict = String(incident.verdict || 'INCONCLUSIVE').toUpperCase();
  const verdictTone =
    verdict === 'BENIGN' ? 'bg-emerald-50 text-emerald-700 border-emerald-200' :
    verdict === 'MALICIOUS' ? 'bg-rose-50 text-rose-700 border-rose-200' :
    verdict === 'SUSPICIOUS' ? 'bg-amber-50 text-amber-800 border-amber-200' :
    'bg-slate-100 text-slate-700 border-slate-200';
  const evidence = incident.evidence_items || [];
  const tools = incident.tool_executions || [];

  return (
    <section className="sticky top-0 z-30 mb-3 rounded-lg border border-slate-200 bg-white/95 shadow-sm backdrop-blur" aria-label="Selected email">
      <div className="flex min-w-0 flex-wrap items-center gap-2 px-3 py-2">
        <span className="shrink-0 text-[10px] font-bold uppercase tracking-wide text-slate-500">Selected email</span>
        <span className={`shrink-0 rounded-full border px-2 py-1 text-[10px] font-semibold ${verdictTone}`}>{verdictLabel(verdict)}</span>
        <div className="min-w-0 flex-1 truncate text-[11px] text-slate-800" title={`${incident.subject || incident.title || 'Subject not recorded'} — ${incident.sender || 'Sender not recorded'}`}>
          <span className="font-semibold">{incident.subject || incident.title || 'Subject not recorded'}</span>
          <span className="text-slate-500"> · {incident.sender || 'Sender not recorded'}</span>
        </div>
        <button type="button" onClick={onClearSelection} className="shrink-0 rounded-md border border-slate-200 px-2.5 py-1.5 text-[10px] font-semibold text-slate-600 hover:bg-slate-50">
          Change email
        </button>
        <button type="button" onClick={onOpenDetails} className="shrink-0 rounded-md bg-slate-900 px-2.5 py-1.5 text-[10px] font-semibold text-white hover:bg-slate-700">
          Open full analysis
        </button>
      </div>
      <details className="border-t border-slate-100 px-3 py-1.5 text-[10px] text-slate-500">
        <summary className="cursor-pointer select-none font-semibold text-slate-600">Technical details</summary>
        <div className="grid gap-x-4 gap-y-1 py-2 sm:grid-cols-3">
          <div>Incident ID: <span className="font-mono text-slate-700">{incident.incident_id}</span></div>
          <div>Message ID: <span className="font-mono text-slate-700">{incident.source_message_id || 'Not retained'}</span></div>
          <div>Thread ID: <span className="font-mono text-slate-700">{incident.source_thread_id || 'Not retained'}</span></div>
          <div>Evidence records: <span className="font-semibold text-slate-700">{evidence.length}</span></div>
          <div>Recorded tool runs: <span className="font-semibold text-slate-700">{tools.length}</span></div>
          <div>Mailbox: <span className="font-mono text-slate-700">{incident.source_mailbox_id || 'Not retained'}</span></div>
        </div>
      </details>
    </section>
  );
}
'''
component_text = component.read_text(encoding="utf-8")
component_changed = not ("onClearSelection" in component_text and "Technical details" in component_text and "sticky top-0" in component_text)

if "source_thread_id?: string | null;" in types_text:
    types_changed = False
else:
    old_type = "  source_message_id?: string | null;\n"
    if types_text.count(old_type) != 1:
        print(f"[FAIL] source_message_id type anchor expected once, found {types_text.count(old_type)}. No files changed.")
        raise SystemExit(1)
    types_text = types_text.replace(old_type, old_type + "  source_thread_id?: string | null;\n", 1)
    types_changed = True

# All anchors validated before any writes.
changed_files = []
backup_dir = ROOT / ".patch_backups" / ("step1_" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ"))
for path, changed in [(page, page_changed), (component, component_changed), (types, types_changed)]:
    if changed:
        target = backup_dir / path.relative_to(ROOT)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, target)
        changed_files.append(path)
if page_changed:
    page.write_text(page_text, encoding="utf-8")
    print("[PATCHED] Selected-email bar now appears only on Inbox, Timeline, Graph, and Exposure.")
else:
    print("[OK] Selected-email view condition already applied.")
if component_changed:
    component.write_text(new_component, encoding="utf-8")
    print("[PATCHED] Compact sticky selected-email bar and Technical details expander.")
else:
    print("[OK] Compact SelectedEmailContext already present.")
if types_changed:
    types.write_text(types_text, encoding="utf-8")
    print("[PATCHED] Frontend type now includes source_thread_id.")
else:
    print("[OK] source_thread_id frontend type already present.")
if changed_files:
    print("[BACKUP] Original files:", backup_dir.relative_to(ROOT))
print("[NEXT] Run npm run typecheck from apps/web, then restart the frontend.")
