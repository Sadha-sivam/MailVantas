import React from 'react';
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
