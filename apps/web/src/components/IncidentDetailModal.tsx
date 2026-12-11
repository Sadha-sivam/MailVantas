'use client';

import { ReasoningCard } from "@/components/ReasoningCard";
import { describeAnalysisStep, describeToolName } from "@/lib/analysisLabels";
import { AttackGraphVisualizer } from "@/components/AttackGraphVisualizer";
import React, { useEffect, useState } from 'react';
import { getIncidentContext, type SenderContextComparison } from '@/lib/api/incidents';
import { ComprehensiveIncidentRecord, PendingApproval } from '@/lib/api/types';

interface IncidentDetailModalProps {
  incident: ComprehensiveIncidentRecord;
  onClose: () => void;
  onReanalyze?: () => Promise<void>;
  onTriggerContainment?: (proposal: PendingApproval) => void;
}

export function IncidentDetailModal({
  incident,
  onClose,
  onReanalyze,
  onTriggerContainment,
}: IncidentDetailModalProps) {
  const [activeTab, setActiveTab] = useState<'overview' | 'context' | 'graph' | 'chain' | 'evidence' | 'trace' | 'tools'>('overview');
  const [contextReport, setContextReport] = useState<SenderContextComparison | null>(null);
  const [contextLoading, setContextLoading] = useState(false);
  const [contextError, setContextError] = useState<string | null>(null);
  const [reanalyzing, setReanalyzing] = useState(false);
  const [reanalyzeError, setReanalyzeError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    setActiveTab('overview');
    setContextLoading(true);
    setContextReport(null);
    setContextError(null);
    getIncidentContext(incident.incident_id)
      .then((report) => { if (active) setContextReport(report); })
      .catch((error: unknown) => { if (active) setContextError(error instanceof Error ? error.message : 'Could not load sender context.'); })
      .finally(() => { if (active) setContextLoading(false); });
    return () => { active = false; };
  }, [incident.incident_id]);

  return (
    <div className="fixed inset-0 z-50 bg-black/60 backdrop-blur-sm flex items-center justify-end p-0 md:p-4 overflow-y-auto animate-in fade-in duration-200 font-sans">
      <div className="bg-white border-l md:border border-[#e7e9ee] w-full max-w-2xl h-full md:h-auto md:max-h-[92vh] md:rounded-2xl shadow-2xl flex flex-col overflow-hidden transition-all">
        {/* Header Bar */}
        <div className="p-6 border-b border-[#e7e9ee] flex items-start justify-between bg-[#fafbfc]">
          <div>
            <div className="flex items-center gap-2 mb-2">
              <span className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded text-[10px] font-mono font-bold ${
                incident.severity === 'CRITICAL'
                  ? 'bg-rose-50 text-rose-600 border border-rose-200'
                  : incident.severity === 'HIGH'
                  ? 'bg-orange-50 text-orange-600 border border-orange-200'
                  : 'bg-blue-50 text-blue-600 border border-blue-200'
              }`}>
                {incident.severity}
              </span>
              <span className="text-xs font-mono text-[#737986] font-medium">ID: {incident.incident_id}</span>
              <span className="text-xs font-mono font-bold text-[#16945b]">
                Score: {incident.overall_risk_score} / 100
              </span>
              <span className="text-xs font-mono text-[#505660]">
                Verdict: {incident.verdict || 'INCONCLUSIVE'}
              </span>
            </div>
            <h2 className="text-lg font-bold text-[#111318] tracking-tight">{incident.subject || incident.title}</h2>
            <p className="mt-1 text-[11px] text-[#64748b] break-all">From: {incident.sender || 'Not recorded'} · To: {incident.target_identity || incident.recipient || 'Not recorded'}</p>
            <p className="mt-1 text-[10px] font-mono text-[#94a3b8] break-all">Message ID: {incident.source_message_id || 'Not retained'} · Provider: {incident.source_provider || incident.mail_platform || 'Not recorded'} · Email date: {incident.email_date || 'Not present / not parseable'} · Processed: {incident.timestamp || incident.created_at || 'Time not recorded'}</p>
          </div>
          <div className="flex shrink-0 items-center gap-2">
            {String(incident.source_provider || '').toLowerCase() === 'gmail' && incident.source_message_id && onReanalyze && (
              <div className="flex flex-col items-end gap-1">
                <button
                  type="button"
                  disabled={reanalyzing}
                  onClick={async () => {
                    setReanalyzing(true);
                    setReanalyzeError(null);
                    try { await onReanalyze(); }
                    catch (error) { setReanalyzeError(error instanceof Error ? error.message : 'Could not re-run this email'); }
                    finally { setReanalyzing(false); }
                  }}
                  className="rounded-lg bg-[#1d5eea] px-3 py-2 text-[10px] font-semibold text-white hover:bg-blue-700 disabled:cursor-not-allowed disabled:opacity-60"
                  title="Fetch the original Gmail message and create a fresh investigation"
                >
                  {reanalyzing ? 'Re-running…' : 'Re-run investigation'}
                </button>
                {reanalyzeError && <span role="alert" className="max-w-48 text-right text-[10px] text-rose-600">{reanalyzeError}</span>}
              </div>
            )}
            <button
              onClick={onClose}
              aria-label="Close incident details"
              className="p-1.5 rounded-lg text-[#737986] hover:text-[#111318] hover:bg-[#f2f4f7] transition cursor-pointer"
            >
              <svg className="w-5 h-5" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M6 18L18 6M6 6l12 12" />
              </svg>
            </button>
          </div>
        </div>

        {/* Modal Tabs */}
        <div className="flex border-b border-[#e7e9ee] px-6 text-xs font-semibold space-x-6 bg-[#f8fafc] overflow-x-auto">
          <button
            onClick={() => setActiveTab('overview')}
            className={`py-3 border-b-2 transition-all cursor-pointer font-mono text-[11px] whitespace-nowrap ${
              activeTab === 'overview'
                ? 'border-[#1d5eea] text-[#1d5eea] font-bold'
                : 'border-transparent text-[#737986] hover:text-[#111318]'
            }`}
          >
            01_OVERVIEW
          </button>
          <button
            onClick={() => setActiveTab('context')}
            className={`py-3 border-b-2 transition-all cursor-pointer font-mono text-[11px] whitespace-nowrap ${
              activeTab === 'context'
                ? 'border-[#1d5eea] text-[#1d5eea] font-bold'
                : 'border-transparent text-[#737986] hover:text-[#111318]'
            }`}
          >
            02_CONTEXT_CHANGE
          </button>
          <button
            onClick={() => setActiveTab('graph')}
            className={`py-3 border-b-2 transition-all cursor-pointer font-mono text-[11px] whitespace-nowrap ${
              activeTab === 'graph'
                ? 'border-[#1d5eea] text-[#1d5eea] font-bold'
                : 'border-transparent text-[#737986] hover:text-[#111318]'
            }`}
          >
            03_EMAIL_GRAPH
          </button>
          <button
            onClick={() => setActiveTab('chain')}
            className={`py-3 border-b-2 transition-all cursor-pointer font-mono text-[11px] whitespace-nowrap ${
              activeTab === 'chain'
                ? 'border-[#1d5eea] text-[#1d5eea] font-bold'
                : 'border-transparent text-[#737986] hover:text-[#111318]'
            }`}
          >
            04_ATTACK_CHAIN ({incident.attack_chain?.length || 0})
          </button>
          <button
            onClick={() => setActiveTab('evidence')}
            className={`py-3 border-b-2 transition-all cursor-pointer font-mono text-[11px] whitespace-nowrap ${
              activeTab === 'evidence'
                ? 'border-[#1d5eea] text-[#1d5eea] font-bold'
                : 'border-transparent text-[#737986] hover:text-[#111318]'
            }`}
          >
            05_EVIDENCE ({incident.evidence_items?.length || 0})
          </button>
          <button
            onClick={() => setActiveTab('trace')}
            className={`py-3 border-b-2 transition-all cursor-pointer font-mono text-[11px] whitespace-nowrap ${
              activeTab === 'trace'
                ? 'border-[#1d5eea] text-[#1d5eea] font-bold'
                : 'border-transparent text-[#737986] hover:text-[#111318]'
            }`}
          >
            06_DECISIONS ({incident.decision_trace?.length || 0})
          </button>
          <button
            onClick={() => setActiveTab('tools')}
            className={`py-3 border-b-2 transition-all cursor-pointer font-mono text-[11px] whitespace-nowrap ${
              activeTab === 'tools'
                ? 'border-[#1d5eea] text-[#1d5eea] font-bold'
                : 'border-transparent text-[#737986] hover:text-[#111318]'
            }`}
          >
            07_TOOLS ({incident.tool_executions?.length || 0})
          </button>
        </div>

        {/* Content Body */}
        <div className="p-6 overflow-y-auto space-y-6 flex-1 text-xs custom-scroll">
          {activeTab === 'context' && (
            <div className="space-y-4">
              <div className="rounded-xl border border-[#dce6fb] bg-[#f7faff] p-4">
                <div className="flex items-center justify-between gap-3">
                  <div>
                    <div className="text-[10px] uppercase tracking-wider font-mono font-bold text-[#1d5eea]">Sender context intelligence</div>
                    <h3 className="text-sm font-bold text-[#111318] mt-1">What changed compared with previous messages?</h3>
                  </div>
                  {contextReport && <span className="text-[10px] font-mono text-[#737986]">{contextReport.history_count} prior record(s)</span>}
                </div>
                <p className="text-xs text-[#505660] mt-2">{contextLoading ? 'Comparing available sender history…' : contextError || contextReport?.message || 'Context comparison has not loaded.'}</p>
              </div>

              {contextReport?.changes?.length ? (
                <div className="space-y-2">
                  {contextReport.changes.map((change, index) => (
                    <div key={`${change.type}-${index}`} className="rounded-xl border border-amber-200 bg-amber-50/60 p-3.5">
                      <div className="text-xs font-bold text-amber-800">{change.title}</div>
                      <p className="text-xs text-[#505660] mt-1">{change.detail}</p>
                      <p className="text-[10px] text-[#737986] mt-2">Evidence: {change.evidence}</p>
                    </div>
                  ))}
                </div>
              ) : null}

              {contextReport?.checks?.length ? (
                <div className="rounded-xl border border-[#e7e9ee] overflow-hidden">
                  <div className="bg-[#f8fafc] px-3.5 py-2 text-[10px] uppercase font-mono font-bold text-[#737986]">Comparable fields</div>
                  {contextReport.checks.map((check) => (
                    <div key={check.field} className="grid grid-cols-[minmax(90px,0.7fr)_minmax(0,1.5fr)] gap-3 border-t border-[#e7e9ee] p-3">
                      <div>
                        <div className="text-xs font-semibold text-[#20232a]">{check.field}</div>
                        <span className={`inline-block mt-1 text-[9px] font-mono font-bold ${check.status === 'NEW' ? 'text-amber-700' : check.status === 'SEEN_BEFORE' ? 'text-[#16945b]' : 'text-[#737986]'}`}>{check.status.replaceAll('_', ' ')}</span>
                      </div>
                      <div className="text-[10px] text-[#505660] break-words"><div><b>Current:</b> {check.current}</div><div className="mt-1"><b>Previous:</b> {check.previous}</div></div>
                    </div>
                  ))}
                </div>
              ) : null}

              {contextReport?.limitations?.length ? (
                <div className="rounded-xl border border-[#e7e9ee] p-3.5">
                  <div className="text-[10px] uppercase font-mono font-bold text-[#737986] mb-2">Scope & limitations</div>
                  <ul className="list-disc pl-4 space-y-1 text-[10px] text-[#737986]">{contextReport.limitations.map((item, index) => <li key={index}>{item}</li>)}</ul>
                </div>
              ) : null}
            </div>
          )}

          {activeTab === 'overview' && (
            <>
              <section className="rounded-xl border border-blue-200 bg-blue-50/50 p-4 space-y-3">
                <div>
                  <div className="text-[10px] font-bold uppercase tracking-wider text-blue-700">Email selected for this analysis</div>
                  <h3 className="mt-1 break-words text-sm font-bold text-slate-900">{incident.subject || incident.title || 'Subject not recorded'}</h3>
                  <p className="mt-1 break-all text-[11px] text-slate-600">{incident.sender || 'Sender not recorded'} → {incident.target_identity || incident.recipient || 'Recipient not recorded'}</p>
                  <p className="mt-1 break-all font-mono text-[9px] text-slate-500">Incident {incident.incident_id} · Message {incident.source_message_id || 'ID not retained'}</p>
                </div>
                <div className="grid grid-cols-2 gap-2 sm:grid-cols-3">
                  <div className="rounded-lg bg-white p-2.5"><div className="text-[9px] uppercase text-slate-500">Tool execution records</div><div className="mt-1 text-lg font-bold text-slate-900">{incident.tool_executions?.length || 0}</div></div>
                  <div className="rounded-lg bg-white p-2.5"><div className="text-[9px] uppercase text-slate-500">Evidence records</div><div className="mt-1 text-lg font-bold text-slate-900">{incident.evidence_items?.length || 0}</div></div>
                  <div className="rounded-lg bg-white p-2.5"><div className="text-[9px] uppercase text-slate-500">Recorded decisions</div><div className="mt-1 text-lg font-bold text-slate-900">{incident.decision_trace?.length || 0}</div></div>
                </div>
                <details className="text-[10px]">
                  <summary className="cursor-pointer font-semibold text-blue-700">See exactly which tools and evidence are recorded</summary>
                  <div className="mt-2 grid gap-3 sm:grid-cols-2">
                    <div className="rounded-lg border border-blue-100 bg-white p-3">
                      <div className="mb-1 font-bold text-slate-700">Tool runs</div>
                      {incident.tool_executions?.length ? incident.tool_executions.map((tool, index) => <div key={tool.execution_id || index} className="border-b border-slate-100 py-1 text-slate-600"><strong>{describeToolName(tool.tool_name)}</strong> · {tool.status} · {tool.result_summary || 'No result summary recorded'} <span className="text-slate-400">({tool.tool_name})</span></div>) : <p className="text-slate-500">No tool execution record is attached to this email.</p>}
                    </div>
                    <div className="rounded-lg border border-blue-100 bg-white p-3">
                      <div className="mb-1 font-bold text-slate-700">Evidence types</div>
                      {incident.evidence_items?.length ? Array.from(new Set(incident.evidence_items.map((item) => item.type))).map((type) => <div key={type} className="py-1 text-slate-600">{String(type).replace(/_/g, ' ')}</div>) : <p className="text-slate-500">No evidence item is attached to this email.</p>}
                    </div>
                  </div>
                </details>
              </section>
              {incident.explanation && (
                <section className="rounded-xl border border-[#e7e9ee] bg-white p-4 space-y-3">
                  <div>
                    <div className="text-[10px] font-bold uppercase tracking-wider text-[#1d5eea]">Why MailVantas reached this verdict</div>
                    <p className="mt-1 text-xs leading-5 text-[#20232a]">{incident.explanation.what_does_it_mean || 'No verdict explanation was recorded.'}</p>
                  </div>
                  <div className="grid gap-3 sm:grid-cols-2">
                    <div className="rounded-lg bg-[#f8fafc] p-3">
                      <h4 className="text-[10px] font-bold uppercase tracking-wide text-slate-600">What was observed</h4>
                      {incident.explanation.what_did_we_observe?.length ? <ul className="mt-2 list-disc space-y-1 pl-4 text-[10px] text-slate-600">{incident.explanation.what_did_we_observe.map((item, index) => <li key={index}>{item}</li>)}</ul> : <p className="mt-2 text-[10px] text-slate-500">No observation summary recorded.</p>}
                    </div>
                    <div className="rounded-lg bg-[#f8fafc] p-3">
                      <h4 className="text-[10px] font-bold uppercase tracking-wide text-slate-600">What was investigated</h4>
                      {incident.explanation.what_did_we_investigate?.length ? <ul className="mt-2 list-disc space-y-1 pl-4 text-[10px] text-slate-600">{incident.explanation.what_did_we_investigate.map((item, index) => <li key={index}>{describeAnalysisStep(item)}</li>)}</ul> : <p className="mt-2 text-[10px] text-slate-500">No investigation checklist was recorded.</p>}
                    </div>
                    <div className="rounded-lg bg-amber-50/70 p-3">
                      <h4 className="text-[10px] font-bold uppercase tracking-wide text-amber-800">What was not investigated</h4>
                      {incident.explanation.what_did_we_not_investigate?.length ? <ul className="mt-2 list-disc space-y-1 pl-4 text-[10px] text-amber-900">{incident.explanation.what_did_we_not_investigate.map((item, index) => <li key={index}>{item}</li>)}</ul> : <p className="mt-2 text-[10px] text-slate-500">No uninvestigated areas were listed.</p>}
                    </div>
                    <div className="rounded-lg bg-[#f8fafc] p-3">
                      <h4 className="text-[10px] font-bold uppercase tracking-wide text-slate-600">What remains unknown</h4>
                      {incident.explanation.what_remains_unknown?.length ? <ul className="mt-2 list-disc space-y-1 pl-4 text-[10px] text-slate-600">{incident.explanation.what_remains_unknown.map((item, index) => <li key={index}>{item}</li>)}</ul> : <p className="mt-2 text-[10px] text-slate-500">No unknowns were listed in the explanation record.</p>}
                    </div>
                  </div>
                  {incident.explanation.what_should_the_analyst_do_next?.length ? <div className="rounded-lg border border-blue-100 bg-blue-50/50 p-3"><h4 className="text-[10px] font-bold uppercase tracking-wide text-blue-800">Recommended next step</h4><ul className="mt-1 list-disc space-y-1 pl-4 text-[10px] text-blue-900">{incident.explanation.what_should_the_analyst_do_next.map((item, index) => <li key={index}>{item}</li>)}</ul></div> : null}
                  <details className="text-[10px]"><summary className="cursor-pointer font-semibold text-blue-700">Technical evidence and risk explanation</summary><div className="mt-2 space-y-1 text-slate-600"><div>Evidence IDs: {incident.explanation.what_evidence_supports_it?.join(', ') || 'Not recorded'}</div>{incident.explanation.why_did_the_risk_score_change?.map((item, index) => <div key={index}>{item}</div>)}</div></details>
                </section>
              )}
              {/* Metadata Cards */}
              <div className="grid grid-cols-2 gap-3">
                <div className="p-3.5 rounded-xl bg-[#f8fafc] border border-[#e7e9ee]">
                  <span className="text-[#737986] text-[10px] uppercase font-mono block">Sender</span>
                  <span className="text-[#111318] font-mono font-medium text-xs mt-1 block truncate">
                    {incident.sender}
                  </span>
                </div>
                <div className="p-3.5 rounded-xl bg-[#f8fafc] border border-[#e7e9ee]">
                  <span className="text-[#737986] text-[10px] uppercase font-mono block">Target Identity</span>
                  <span className="text-[#1d5eea] font-mono font-medium text-xs mt-1 block truncate">
                    {incident.target_identity || incident.recipient}
                  </span>
                </div>
                <div className="p-3.5 rounded-xl bg-[#f8fafc] border border-[#e7e9ee]">
                  <span className="text-[#737986] text-[10px] uppercase font-mono block">Exposure State</span>
                  <span className="text-amber-600 font-mono font-medium text-xs mt-1 block">
                    {incident.exposure_status}
                  </span>
                </div>
                <div className="p-3.5 rounded-xl bg-[#f8fafc] border border-[#e7e9ee]">
                  <span className="text-[#737986] text-[10px] uppercase font-mono block">Mail Platform</span>
                  <span className="text-[#505660] font-mono font-bold text-xs mt-1 block truncate">
                    {incident.mail_platform}
                  </span>
                </div>
              </div>

              {/* Deterministic action-intent cues: advisory only, never part of the verdict score. */}
              <div className="rounded-xl border border-[#dce6fb] bg-[#f7faff] p-4 space-y-3">
                <div className="flex items-center justify-between gap-3">
                  <div>
                    <div className="text-[10px] uppercase tracking-wider font-mono font-bold text-[#1d5eea]">Human action surface</div>
                    <h4 className="text-sm font-bold text-[#111318] mt-1">What might this email ask you to do?</h4>
                  </div>
                  <span className="text-[9px] font-mono text-[#737986]">ADVISORY ONLY</span>
                </div>
                {incident.request_signals?.length ? (
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                    {incident.request_signals.map((signal, index) => (
                      <div key={`${String(signal.type || 'signal')}-${index}`} className="rounded-lg border border-[#e7e9ee] bg-white p-3">
                        <div className="text-xs font-semibold text-[#20232a]">{String(signal.label || 'Observed cue')}</div>
                        {Array.isArray(signal.matched_terms) && signal.matched_terms.length > 0 && (
                          <div className="flex flex-wrap gap-1 mt-2">{signal.matched_terms.map((term, termIndex) => <span key={termIndex} className="rounded bg-[#f1f4f8] px-1.5 py-0.5 text-[10px] text-[#505660]">{String(term)}</span>)}</div>
                        )}
                        {typeof signal.count === 'number' && <div className="text-[10px] text-[#505660] mt-1">Count: {signal.count}{Array.isArray(signal.filenames) && signal.filenames.length ? ` · ${signal.filenames.join(', ')}` : ''}</div>}
                        <p className="text-[10px] text-[#737986] mt-2">{String(signal.interpretation || 'Review the source evidence.')}</p>
                      </div>
                    ))}
                  </div>
                ) : (
                  <p className="text-xs text-[#505660]">No configured action-language cues were matched. This does not prove that the email contains no request.</p>
                )}
                <p className="text-[10px] text-[#737986]">These deterministic language cues do not change the risk score or verdict. A keyword match is not proof of malicious intent.</p>
              </div>

              {/* Pending Approvals Section */}
              {incident.pending_approvals && incident.pending_approvals.length > 0 && (
                <div className="space-y-3">
                  <div className="flex items-center justify-between">
                    <h4 className="text-xs font-bold uppercase font-mono text-amber-600 tracking-wider flex items-center gap-1.5">
                      <span className="w-2 h-2 rounded-full bg-amber-500 animate-ping" />
                      Pending Human Authorization ({incident.pending_approvals.length})
                    </h4>
                  </div>
                  <div className="space-y-2">
                    {incident.pending_approvals.map((appr, idx) => (
                      <div
                        key={idx}
                        className="p-3.5 rounded-xl bg-amber-50/60 border border-amber-200 flex items-center justify-between gap-3"
                      >
                        <div>
                          <div className="flex items-center gap-2">
                            <span className="font-mono font-bold text-[#111318] text-xs">
                              {appr.tool_name}
                            </span>
                            <span className="text-[10px] font-mono font-bold text-amber-700 bg-white px-2 py-0.5 rounded border border-amber-200">
                              {appr.approval_token}
                            </span>
                          </div>
                          <p className="text-[#505660] text-xs mt-1">{appr.reasoning}</p>
                        </div>
                        {onTriggerContainment && (
                          <button
                            onClick={() => onTriggerContainment(appr)}
                            className="px-3.5 py-1.5 text-xs font-bold bg-[#111318] hover:bg-[#252830] text-white rounded-lg transition font-mono uppercase shrink-0"
                          >
                            Review & Authorize
                          </button>
                        )}
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* Recommended Actions */}
              <div className="space-y-3">
                <h4 className="text-xs font-bold uppercase font-mono text-[#737986] tracking-wider">
                  Recommended Containment Actions
                </h4>
                <div className="space-y-2">
                  {incident.recommended_actions?.map((act, idx) => (
                    <div
                      key={idx}
                      className="p-3.5 rounded-xl bg-white border border-[#e7e9ee] flex items-center justify-between gap-4"
                    >
                      <div>
                        <div className="flex items-center gap-2">
                          <span className="font-mono font-bold text-[#111318] text-xs">
                            {act.action || act.name}
                          </span>
                          {act.requires_approval && (
                            <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-amber-50 text-amber-600 border border-amber-200">
                              Requires Approval
                            </span>
                          )}
                        </div>
                        <p className="text-[#737986] text-xs mt-0.5">{act.reasoning}</p>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            </>
          )}

          {activeTab === 'graph' && (
            <div className="space-y-3 -mx-2">
              <div className="px-2">
                <h4 className="text-xs font-bold uppercase font-mono text-[#737986] tracking-wider">Email-specific evidence relationships</h4>
                <p className="mt-1 text-[11px] text-[#64748b]">This graph belongs to {incident.incident_id}. It shows only entities and relationships recorded for this email.</p>
              </div>
              <AttackGraphVisualizer incident={incident} />
            </div>
          )}

          {activeTab === 'chain' && (
            <div className="space-y-3">
              <h4 className="text-xs font-bold uppercase font-mono text-[#737986] tracking-wider">
                Recorded Investigation Sequence
              </h4>
              <p className="text-[11px] leading-5 text-[#64748b]">These stages describe what MailVantas observed or mapped from the email evidence. They do not prove that the recipient clicked a link, opened an attachment, or that an attack executed.</p>
              <div className="space-y-2.5">
                {incident.attack_chain?.map((stage, idx) => (
                  <div
                    key={idx}
                    className="p-3.5 rounded-xl bg-[#f8fafc] border border-[#e7e9ee] flex items-start gap-3"
                  >
                    <div className="w-6 h-6 rounded-lg bg-[#f0f4ff] border border-[#1d5eea]/30 text-[#1d5eea] font-mono text-xs flex items-center justify-center shrink-0 font-bold">
                      {idx + 1}
                    </div>
                    <div>
                      <div className="flex items-center gap-2">
                        <span className="font-mono text-[10px] text-[#1d5eea] font-bold uppercase">
                          {stage.stage || stage.node}
                        </span>
                        <span className="text-xs font-bold text-[#111318]">
                          {stage.technique || stage.type}
                        </span>
                      </div>
                      <p className="text-xs text-[#505660] mt-1">{stage.description}</p>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {activeTab === 'evidence' && (
            <div className="space-y-3">
              <h4 className="text-xs font-bold uppercase font-mono text-[#737986] tracking-wider">
                Authoritative Evidence Items ({incident.evidence_items?.length || 0})
              </h4>
              <div className="space-y-2">
                {incident.evidence_items?.map((ev, idx) => {
                  const unicode = ev.metadata?.unicode_details;

                  return (
                    <div key={idx} className="p-3 rounded-xl bg-[#f8fafc] border border-[#e7e9ee] space-y-2">
                      <div className="flex items-center justify-between">
                        <span className="font-mono text-[10px] font-bold text-[#1d5eea]">{ev.evidence_id} · {ev.type}</span>
                        <span className="text-[10px] font-mono text-[#16945b] font-bold">{ev.confidence} CONFIDENCE</span>
                      </div>
                      <div className="text-xs text-[#111318] font-mono break-all">{ev.value}</div>
                      <div className="text-[10px] text-[#737986]">Source: {ev.source}</div>

                      {unicode && (
                        <details className="mt-2 rounded-lg border border-[#dbe3ef] bg-white p-3">
                          <summary className="cursor-pointer text-xs font-bold text-[#1d5eea]">
                            Unicode Forensic Details
                          </summary>

                          <div className="mt-3 space-y-3 text-xs">
                            <div className="grid grid-cols-2 gap-3">
                              <div>
                                <div className="text-[10px] text-[#737986]">ANOMALY TYPE</div>
                                <div className="font-mono font-bold">{unicode.anomaly_type}</div>
                              </div>
                              <div>
                                <div className="text-[10px] text-[#737986]">RISK IMPACT</div>
                                <div className="font-mono font-bold">{unicode.risk_impact}</div>
                              </div>
                            </div>

                            <div>
                              <div className="text-[10px] text-[#737986]">LOCATION</div>
                              <div className="font-mono break-all">{unicode.location}</div>
                            </div>

                            <div>
                              <div className="text-[10px] text-[#737986]">CODE POINTS</div>
                              <div className="font-mono">{unicode.codepoints.join(", ") || "Not recorded"}</div>
                            </div>

                            <div>
                              <div className="text-[10px] text-[#737986]">DETECTED CHARACTERS</div>
                              <div className="font-mono break-all">{unicode.detected_chars.join(" ") || "Not recorded"}</div>
                            </div>

                            <div>
                              <div className="text-[10px] text-[#737986]">ORIGINAL TEXT</div>
                              <pre className="mt-1 whitespace-pre-wrap break-all rounded bg-[#f1f5f9] p-2 font-mono">{unicode.raw_text}</pre>
                            </div>

                            <div>
                              <div className="text-[10px] text-[#737986]">CLEANED TEXT</div>
                              <pre className="mt-1 whitespace-pre-wrap break-all rounded bg-[#f1f5f9] p-2 font-mono">{unicode.cleaned_text}</pre>
                            </div>

                            <div>
                              <div className="text-[10px] text-[#737986]">DESCRIPTION</div>
                              <div>{unicode.description}</div>
                            </div>
                          </div>
                        </details>
                      )}
                    </div>
                  );
                })}
              </div>
            </div>
          )}

          {activeTab === 'trace' && (
            <div className="space-y-3">
              <h4 className="text-xs font-bold uppercase font-mono text-[#737986] tracking-wider">
                Planner Decision Trace ({incident.decision_trace?.length || 0})
              </h4>
              <div className="space-y-2">
                {incident.decision_trace?.map((dec, idx) => (
                  <div key={idx} className="p-3 rounded-xl bg-[#f8fafc] border border-[#e7e9ee] space-y-1.5">
                    <div className="flex items-center justify-between">
                      <span className="font-mono text-[10px] font-bold text-purple-600">{dec.decision_id} · {dec.action}</span>
                      <span className="text-[10px] font-mono text-[#737986]">{dec.confidence} CONFIDENCE</span>
                    </div>
                    <ReasoningCard
                      action={dec.decision.startsWith('RUN_TOOL') ? 'RUN_TOOL' : 'STOP'}
                      tool={dec.decision.startsWith('RUN_TOOL') ? dec.action : null}
                      plannerType={dec.planner_type}
                      model={dec.model}
                      rationale={dec.reason}
                      steps={dec.reasoning_steps}
                      thoughts={dec.reasoning_trace}
                      overrideReason={dec.override_reason}
                      llmProposal={dec.llm_proposal}
                    />
                    <div className="text-[10px] text-[#737986] font-mono">
                      Result: {dec.result}
                      {dec.trigger_evidence_ids && dec.trigger_evidence_ids.length > 0 && <> · evidence {dec.trigger_evidence_ids.join(', ')}</>}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {activeTab === 'tools' && (
            <div className="space-y-3">
              <h4 className="text-xs font-bold uppercase font-mono text-[#737986] tracking-wider">
                Deterministic Tool Executions ({incident.tool_executions?.length || 0})
              </h4>
              <div className="space-y-2">
                {incident.tool_executions?.map((t, idx) => (
                  <div key={idx} className="p-3 rounded-xl bg-[#f8fafc] border border-[#e7e9ee] space-y-1">
                    <div className="flex items-center justify-between">
                      <span className="font-mono text-xs font-bold text-[#111318]">{t.tool_name}</span>
                      <span className="font-mono text-[10px] text-[#16945b] font-bold">{t.status} ({t.duration_ms}ms)</span>
                    </div>
                    <div className="text-xs text-[#505660] font-mono">{t.result_summary}</div>
                    {t.input_parameters && (
                      <pre className="text-[10px] font-mono bg-white p-2 rounded border border-[#e7e9ee] overflow-x-auto text-[#505660]">
                        {JSON.stringify(t.input_parameters, null, 2)}
                      </pre>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
