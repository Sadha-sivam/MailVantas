"use client";

import React, { useMemo } from "react";
import { AgentLifecycleEvent, ComprehensiveIncidentRecord } from "@/lib/api/types";
import { PixelAgents, moodFromEvent } from "@/components/PixelAgents";
import { ReasoningCard } from "@/components/ReasoningCard";
import { describeToolName } from "@/lib/analysisLabels";

export interface StreamEvent {
  event_type: string;
  stage: string;
  message: string;
  timestamp: string;
  data?: Record<string, unknown>;
}

type AnyEvent = StreamEvent | AgentLifecycleEvent;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}


interface AgentLiveStreamVisualizerProps {
  events: AnyEvent[];
  isStreaming: boolean;
  onClear?: () => void;
  incident?: ComprehensiveIncidentRecord | null;
}

// Map the event types emitted by the backend to the investigation phases
const mapEventToStage = (event: AnyEvent): string => {
  if ("stage" in event && event.stage) return event.stage;
  switch (event.event_type) {
    case "agent.started":
      return "START";
    case "agent.thinking":
      return "THINK";
    case "agent.planner.selected":
      return "DECIDE";
    case "agent.tool.executed":
      return "TOOLS";
    case "agent.evidence.created":
      return "EVIDENCE";
    case "agent.proposal.created":
      return "APPROVAL";
    case "agent.completed":
    case "agent.failed":
      return "DONE";
    default:
      return "OTHER";
  }
};

const STAGES = [
  { key: "START", label: "Investigation started", short: "START" },
  { key: "THINK", label: "Think", short: "THINK" },
  { key: "DECIDE", label: "Decide", short: "DECIDE" },
  { key: "TOOLS", label: "Run tool", short: "TOOL" },
  { key: "EVIDENCE", label: "Record evidence", short: "EVIDENCE" },
  { key: "APPROVAL", label: "Approval proposal", short: "APPROVAL" },
  { key: "DONE", label: "Result recorded", short: "RESULT" },
];

const TAGS: Record<string, [string, string]> = {
  "agent.started": ["START", "bg-blue-500/10 text-blue-600 border-blue-500/30"],
  "agent.thinking": ["THINKING", "bg-violet-500/10 text-violet-600 border-violet-500/30"],
  "agent.planner.selected": ["DECISION", "bg-indigo-500/10 text-indigo-600 border-indigo-500/30"],
  "agent.tool.executed": ["TOOL", "bg-purple-500/10 text-purple-600 border-purple-500/30"],
  "agent.evidence.created": ["EVIDENCE", "bg-rose-500/10 text-rose-600 border-rose-500/30"],
  "agent.proposal.created": ["PROPOSAL", "bg-amber-500/10 text-amber-600 border-amber-500/30"],
  "agent.completed": ["COMPLETE", "bg-emerald-500/10 text-emerald-600 border-emerald-500/30"],
  "agent.failed": ["FAILED", "bg-rose-500/10 text-rose-600 border-rose-500/30"],
};

function friendlyEventMessage(event: AnyEvent): string {
  switch (event.event_type) {
    case "agent.started": return "MailVantas recorded the start of this email investigation.";
    case "agent.thinking": return "The analysis planner reviewed the available information and considered the next investigation step.";
    case "agent.planner.selected": return "MailVantas recorded a decision about which analysis step or tool to use. Expand the decision details for the recorded rationale.";
    case "agent.tool.executed": return "A tool execution event was recorded. Review the tool name, status, and result details below.";
    case "agent.evidence.created": return "MailVantas recorded a new evidence item for this investigation.";
    case "agent.proposal.created": return "An approval proposal was created. This does not mean the action was approved or executed.";
    case "agent.completed": return "The investigation reached a recorded completion event. Review the final verdict separately; completion does not mean the email is safe.";
    case "agent.failed": return "The investigation recorded a failure event. Review the error details before drawing a conclusion.";
    default: return event.message || "An investigation event was recorded.";
  }
}

const Tag: React.FC<{ type: string }> = ({ type }) => {
  const [label, cls] = TAGS[type] || ["EVENT", "bg-slate-500/10 text-slate-600 border-slate-300"];
  return <span className={`inline-flex px-2 py-0.5 rounded text-[10px] font-mono font-bold border ${cls}`}>{label}</span>;
};

export const AgentLiveStreamVisualizer: React.FC<AgentLiveStreamVisualizerProps> = ({ events, isStreaming, onClear, incident }) => {
  const last = events[events.length - 1];
  const activeStage = last ? mapEventToStage(last) : "IDLE";
  const mood = moodFromEvent(last?.event_type, isStreaming);
  const moodDetail = useMemo(() => {
    if (!last) return undefined;
    const d: Record<string, unknown> = ("data" in last && last.data) || {};
    if (last.event_type === "agent.thinking" && Array.isArray(d.open_questions)) return `open: ${d.open_questions.map(String).join(", ")}`;
    if (last.event_type === "agent.tool.executed" && "tool" in last && last.tool) return String(last.tool);
    return undefined;
  }, [last]);

  return (
    <div className="bg-white border border-[#e7e9ee] rounded-xl overflow-hidden shadow-sm">
      <div className="px-5 py-3.5 border-b border-[#e7e9ee] flex items-center justify-between bg-[#fafbfc]">
        <h3 className="text-xs font-bold tracking-wider text-[#111318] font-mono flex items-center gap-2 uppercase">
          Investigation events
          {isStreaming ? (
            <span className="text-[10px] text-[#1d5eea] font-bold px-2 py-0.5 bg-[#f0f4ff] rounded border border-[#1d5eea]/40">LIVE</span>
          ) : (
            <span className="text-[10px] text-[#737986] font-normal">{events.length ? "RECORDED HISTORY" : "NO HISTORY"}</span>
          )}
        </h3>
        {onClear && (
          <button
            onClick={onClear}
            title="Clears only this visible panel; stored investigation records are unchanged."
            className="text-[11px] font-mono text-[#737986] hover:text-[#111318] px-2.5 py-1 rounded bg-white border border-[#e7e9ee] hover:bg-[#f5f6f8] transition"
          >
            CLEAR VIEW
          </button>
        )}
      </div>

      <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 p-3 bg-white border-b border-[#e7e9ee]">
        {[
          { label: "Timeline events", value: events.length, detail: "Events returned for this investigation" },
          { label: "Tool event records", value: events.filter((event) => event.event_type === "agent.tool.executed").length, detail: `Incident tool records: ${incident?.tool_executions?.length ?? "not loaded"}` },
          { label: "Evidence event records", value: events.filter((event) => event.event_type === "agent.evidence.created").length, detail: `Incident evidence items: ${incident?.evidence_items?.length ?? "not loaded"}` },
          { label: "Recorded failures", value: events.filter((event) => event.event_type === "agent.failed" || ("status" in event && String(event.status).toUpperCase() === "FAILED")).length, detail: "Only explicit failure events" },
        ].map((metric) => (
          <div key={metric.label} className="rounded-lg border border-[#e7e9ee] bg-[#fafbfc] p-3">
            <div className="text-[10px] uppercase tracking-wide text-[#737986]">{metric.label}</div>
            <div className="text-lg font-semibold text-[#111318] mt-1">{metric.value}</div>
            <div className="mt-1 text-[9px] text-[#737986]">{metric.detail}</div>
          </div>
        ))}
      </div>
      {incident && (
        <div className="border-b border-[#e7e9ee] bg-blue-50/50 px-4 py-3 text-[10px] text-slate-600">
          Timeline belongs to <strong>{incident.incident_id}</strong> · {incident.subject || incident.title || 'Subject not recorded'} · {incident.sender || 'Sender not recorded'}.
          {events.filter((event) => event.event_type === "agent.tool.executed").length !== (incident.tool_executions?.length || 0) && (
            <span className="mt-1 block text-amber-800">Tool event count and persisted tool execution count differ. Both source counts are shown separately; this view does not invent missing events.</span>
          )}
          {events.filter((event) => event.event_type === "agent.evidence.created").length !== (incident.evidence_items?.length || 0) && (
            <span className="mt-1 block text-amber-800">Evidence event count and persisted evidence item count differ. Both source counts are shown separately.</span>
          )}
        </div>
      )}

      <div className="p-3 border-b border-[#e7e9ee] bg-[#fbfcfe]">
        <PixelAgents mood={mood} detail={moodDetail} />
      </div>

      <div className="p-3 bg-[#f8fafc] border-b border-[#e7e9ee]">
        <div className="grid grid-cols-3 md:grid-cols-7 gap-2">
          {STAGES.map((st) => {
            const isCurrent = activeStage === st.key && isStreaming;
            const isPassed = events.some((e) => mapEventToStage(e) === st.key);
            return (
              <div
                key={st.key}
                className={`px-3 py-2 rounded-lg border font-mono ${
                  isCurrent
                    ? "bg-[#f0f4ff] border-[#1d5eea] text-[#1d5eea] font-bold shadow-sm"
                    : isPassed
                    ? "bg-[#f1f5f9] border-[#cbd5e1] text-[#475569]"
                    : "bg-white border-[#e7e9ee] text-[#a0a5af]"
                }`}
              >
                <div className="flex items-center justify-between text-[10px]">
                  <span>{st.short}</span>
                  {isPassed && !isCurrent && <span className="font-bold">•</span>}
                  {isCurrent && <span className="w-1.5 h-1.5 rounded-full bg-[#1d5eea] animate-ping" />}
                </div>
                <div className="text-[11px] font-semibold truncate mt-0.5">{st.label}</div>
                <div className="mt-0.5 text-[9px] opacity-75">{isCurrent ? 'In progress' : isPassed ? 'Event recorded' : 'No event recorded'}</div>
              </div>
            );
          })}
        </div>
        <p className="mt-2 text-[10px] text-[#737986]">A stage is marked only when a matching event is present. “No event recorded” is not a pass, a failure, or proof that the email is safe. An approval proposal is not the same as an approval decision.</p>
      </div>

      <div className="p-4 max-h-[560px] overflow-y-auto text-xs space-y-3 bg-white">
        {events.length === 0 ? (
          <div className="rounded-lg border border-dashed border-[#d9dde5] p-8 text-center">
            <div className="text-sm font-semibold text-[#374151]">No investigation events recorded</div>
            <p className="text-xs text-[#737986] mt-2">This panel is idle. Start an EML investigation or select an incident with stored event history. No agent activity is being simulated.</p>
          </div>
        ) : (
          events.map((ev, idx) => {
            const data: Record<string, unknown> = ("data" in ev && ev.data) || {};
            return (
              <div key={idx} className="flex items-start gap-3 border-b border-[#f5f6f8] pb-3 last:border-none">
                <span className="text-[10px] text-[#a0a5af] whitespace-nowrap pt-0.5 font-mono">
                  {new Date(ev.timestamp).toLocaleTimeString()}
                </span>
                <div className="flex-1 min-w-0 space-y-1.5">
                  <div className="flex items-center gap-2 flex-wrap">
                    <Tag type={ev.event_type} />
                    {"tool" in ev && ev.tool && (
                      <span title={ev.tool} className="text-[10px] text-purple-700 bg-purple-50 px-1.5 py-0.5 rounded border border-purple-200">{describeToolName(ev.tool)}</span>
                    )}
                  </div>
                  {ev.event_type === "agent.planner.selected" ? (
                    <ReasoningCard
                      action={typeof data.action === "string" ? data.action : undefined}
                      tool={typeof data.tool === "string" ? data.tool : undefined}
                      plannerType={typeof data.planner_type === "string" ? data.planner_type : undefined}
                      model={typeof data.model === "string" ? data.model : undefined}
                      latencyMs={typeof data.latency_ms === "number" ? data.latency_ms : undefined}
                      rationale={typeof data.rationale === "string" ? data.rationale : undefined}
                      steps={Array.isArray(data.reasoning_steps) ? data.reasoning_steps.filter((step): step is string => typeof step === "string") : undefined}
                      thoughts={typeof data.reasoning_trace === "string" ? data.reasoning_trace : undefined}
                      overrideReason={typeof data.override_reason === "string" ? data.override_reason : undefined}
                      llmProposal={isRecord(data.llm_proposal) ? data.llm_proposal : undefined}
                      arbitration={isRecord(data.arbitration) ? data.arbitration : undefined}
                    />
                  ) : (
                    <>
                      <p className="text-[#111318] leading-relaxed">{friendlyEventMessage(ev)}</p>
                      {(ev.message && ev.message !== friendlyEventMessage(ev) || Object.keys(data).length > 0) && (
                        <details className="text-[10px] text-[#505660]">
                          <summary className="cursor-pointer select-none text-[#737986]">Technical event details</summary>
                          {ev.message && <p className="mt-2 break-words text-[#505660]">Recorded message: {ev.message}</p>}
                          {Object.keys(data).length > 0 && (
                            <pre className="mt-1 bg-[#f8fafc] p-2 rounded border border-[#e7e9ee] overflow-x-auto font-mono">
                              {JSON.stringify(data, null, 2)}
                            </pre>
                          )}
                        </details>
                      )}

                    </>
                  )}
                </div>
              </div>
            );
          })
        )}
      </div>
    </div>
  );
};
