'use client';

import { Suspense, useCallback, useEffect, useState } from 'react';
import { useSearchParams } from 'next/navigation';
import { apiClient } from '@/lib/api/client';

type GraphNode = {
  id: string; type: string; label: string; risk: string; link_count?: number;
  evidence_ids?: string[]; sample_urls?: string[]; tracking_pattern?: string;
  path_pattern?: string; why_colour?: string; hidden_count?: number;
};
type IncidentGraph = {
  incident_id: string; verdict: string;
  summary: { sender: string; spf_dkim_dmarc: string; link_count: number; distinct_domains: number; unrelated_domains: string[]; attachments: number };
  nodes: GraphNode[]; edges: { source: string; target: string; type: string; risk?: string; width?: number }[];
  honesty_note: string;
};

const riskClass: Record<string, string> = {
  green: 'border-emerald-300 bg-emerald-50 text-emerald-950',
  amber: 'border-amber-300 bg-amber-50 text-amber-950',
  red: 'border-red-400 bg-red-50 text-red-950',
  grey: 'border-slate-300 bg-slate-50 text-slate-800',
};

function GraphContent() {
  const params = useSearchParams();
  const incidentId = params.get('incident') || '';
  const [graph, setGraph] = useState<IncidentGraph | null>(null);
  const [selected, setSelected] = useState<GraphNode | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    if (!incidentId) return;
    setLoading(true); setError(null);
    try {
      const result = await apiClient<IncidentGraph>(`/api/v1/incidents/${encodeURIComponent(incidentId)}/graph`);
      setGraph(result);
      setSelected(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not load this email graph.');
    } finally { setLoading(false); }
  }, [incidentId]);

  useEffect(() => { void load(); }, [load]);

  if (!incidentId) return <main className="mx-auto max-w-4xl p-6"><h1 className="text-xl font-semibold">Evidence graph</h1><p className="mt-2 text-sm text-slate-600">Open this page with an incident selected: /graph?incident=INC-ID.</p></main>;
  return <main className="mx-auto w-full max-w-6xl p-4 sm:p-6">
    <div className="flex flex-wrap items-center justify-between gap-3"><div><p className="text-xs font-semibold uppercase tracking-wide text-slate-500">Email investigation</p><h1 className="text-2xl font-semibold text-slate-950">Where this email&apos;s links go</h1><p className="text-sm text-slate-600">{incidentId}</p></div><button onClick={() => void load()} className="rounded-lg border border-slate-300 px-3 py-2 text-sm focus-visible:outline focus-visible:outline-2 focus-visible:outline-blue-600">Refresh graph</button></div>
    {loading && <p role="status" className="mt-6 rounded-lg bg-slate-50 p-4 text-sm">Loading aggregated evidence graph…</p>}
    {error && <div role="alert" className="mt-6 rounded-lg border border-red-200 bg-red-50 p-4 text-sm text-red-900">{error}<button onClick={() => void load()} className="ml-3 underline focus-visible:outline focus-visible:outline-2">Retry</button></div>}
    {graph && <>
      <section aria-label="Graph summary" className="mt-5 rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
        <div className="flex flex-wrap items-center gap-2"><span className="rounded-full bg-slate-100 px-3 py-1 text-xs font-semibold">{graph.verdict.replaceAll('_', ' ')}</span><span className="text-sm text-slate-700">{graph.summary.spf_dkim_dmarc}</span></div>
        <p className="mt-3 text-sm leading-6 text-slate-800">{graph.summary.link_count} links to {graph.summary.distinct_domains} distinct domains; {graph.summary.unrelated_domains.length} domain(s) do not match the sender or reviewed delivery-platform list. {graph.summary.attachments} attachment(s).</p>
        <p className="mt-1 text-xs text-slate-500">Sender: {graph.summary.sender}</p>
      </section>
      <section aria-label="Evidence graph" className="mt-5 grid min-w-0 gap-4 lg:grid-cols-[minmax(0,1fr)_300px]">
        <div className="min-w-0 rounded-xl border border-slate-200 bg-white p-4">
          <div className="flex flex-col items-stretch gap-3">
            {graph.nodes.filter(n => n.type === 'sender' || n.type === 'email' || n.type === 'recipient').map(node => <div key={node.id} className={`mx-auto w-full max-w-xl rounded-lg border p-3 text-center ${riskClass[node.risk] || riskClass.grey}`}><span className="text-[10px] font-semibold uppercase tracking-wider">{node.type}</span><p className="break-words text-sm font-medium">{node.label}</p></div>)}
            <div className="mx-auto text-xs text-slate-400">↓ Links to these destination domains</div>
            <div className="grid min-w-0 grid-cols-1 gap-2 sm:grid-cols-2">
              {graph.nodes.filter(n => n.type === 'domain' || n.type === 'more').map(node => <button key={node.id} onClick={() => setSelected(node)} className={`min-w-0 rounded-lg border p-3 text-left transition hover:shadow-sm focus-visible:outline focus-visible:outline-2 focus-visible:outline-blue-600 ${riskClass[node.risk] || riskClass.grey}`} aria-label={`Show details for ${node.label}`}><div className="flex items-center justify-between gap-2"><span className="break-all text-sm font-semibold">{node.label}</span>{node.link_count != null && <span className="shrink-0 rounded-full bg-white/70 px-2 py-1 text-xs">{node.link_count} links</span>}</div>{node.tracking_pattern && <p className="mt-1 text-xs">{node.tracking_pattern.replaceAll('_', ' ')}</p>}</button>)}
            </div>
          </div>
          <div className="mt-4 flex flex-wrap gap-3 border-t border-slate-100 pt-3 text-xs text-slate-600"><span>🟢 Same organisation / reviewed platform</span><span>🟠 Unrelated third party</span><span>🔴 Recorded risk signal</span><span>⚪ Not checked</span></div>
        </div>
        <aside className="min-w-0 rounded-xl border border-slate-200 bg-white p-4" aria-live="polite"><h2 className="font-semibold">{selected?.label || 'Domain details'}</h2>{selected ? <><p className="mt-2 text-sm">{selected.why_colour || `${selected.hidden_count || 0} additional domains are not expanded.`}</p>{selected.sample_urls?.length ? <><h3 className="mt-4 text-xs font-semibold uppercase text-slate-500">Redacted sample URLs</h3><ul className="mt-2 space-y-2">{selected.sample_urls.map(url => <li key={url} className="break-all rounded bg-slate-50 p-2 text-xs">{url}</li>)}</ul></> : null}<p className="mt-3 text-xs text-slate-500">Evidence: {(selected.evidence_ids || []).join(', ') || 'Not available'}</p></> : <p className="mt-2 text-sm text-slate-600">Select a destination domain to see its link count, tracking pattern, evidence references and risk explanation.</p>}</aside>
      </section>
      <p className="mt-4 text-xs text-slate-500">{graph.honesty_note}</p>
    </>}
  </main>;
}

export default function GraphPage() {
  return <Suspense fallback={<main className="p-6 text-sm">Loading graph…</main>}><GraphContent /></Suspense>;
}
