'use client';

import React from 'react';
import { ComprehensiveIncidentRecord, GraphEdge, GraphNode } from '@/lib/api/types';

interface Props { incident?: ComprehensiveIncidentRecord | null; }
interface ViewNode { id: string; label: string; name: string; properties: Record<string, unknown>; }
interface ViewEdge { source: string; target: string; relation: string; properties: Record<string, unknown>; }

const COLORS: Record<string, string> = {
  Email: '#2563eb', Sender: '#0f766e', Domain: '#7c3aed', 'Destination Domain': '#7c3aed',
  Recipient: '#0891b2', 'Reply-To': '#b45309', URL: '#d97706', Attachment: '#ea580c',
  'Threat Indicator': '#dc2626', Identity: '#0891b2', Other: '#64748b',
};
const LEGACY_SYNTHETIC = new Set(['ThreatActor', 'Threat Actor', 'Campaign', 'Asset']);

const RELATION_LABELS: Record<string, string> = {
  SENT: 'Sent this email',
  USES_DOMAIN: 'Uses sender domain',
  CONTAINS_LINK: 'Email contains this link',
  HOSTNAME: 'Link points to this domain',
  ADDRESSED_TO: 'Addressed to recipient',
  REPLY_DESTINATION: 'Reply-To address',
  HAS_ATTACHMENT: 'Email includes attachment',
  HAS_INDICATOR: 'Recorded evidence indicator',
};

function relationLabel(relation: string) {
  return RELATION_LABELS[relation] || relation.replace(/_/g, ' ').toLowerCase();
}

function nodeExplanation(label: string) {
  const explanations: Record<string, string> = {
    Sender: 'The sender address recorded in this email.',
    Domain: 'The domain parsed from the sender address. This alone does not establish trust or maliciousness.',
    Email: 'The investigated email record. Its verdict comes from the backend investigation.',
    URL: 'A link extracted from the email. Extraction alone does not mean the link is malicious or was opened.',
    'Destination Domain': 'The hostname parsed from an extracted URL. A hostname is not a reputation verdict.',
    Recipient: 'The recipient address recorded for this email.',
    'Reply-To': 'The Reply-To address recorded in the email headers.',
    Attachment: 'An attachment reference recorded in the email evidence.',
    'Threat Indicator': 'An evidence item recorded by the investigation. Review its source and status before drawing a conclusion.',
    Identity: 'An identity reference recorded in the investigation.',
    Other: 'An entity retained in the investigation graph.',
  };
  return explanations[label] || 'An entity retained in the investigation graph.';
}

function stableId(prefix: string, value: string) {
  return `${prefix}:${value.trim().toLowerCase().replace(/[^a-z0-9]+/g, '-').slice(0, 64)}`;
}

function buildEvidenceGraph(incident: ComprehensiveIncidentRecord | null): { nodes: ViewNode[]; edges: ViewEdge[] } {
  if (!incident) return { nodes: [], edges: [] };
  const suppliedNodes = (incident.graph_context?.nodes || []) as GraphNode[];
  const hasEvidenceGraph = suppliedNodes.some((node) => ['Sender', 'Recipient', 'Domain', 'Destination Domain', 'Reply-To', 'Attachment', 'URL', 'Threat Indicator'].includes(String(node.label || node.type)));
  if (hasEvidenceGraph) {
    const nodes = suppliedNodes.filter((node) => !LEGACY_SYNTHETIC.has(String(node.label || node.type))).map((node) => ({
      id: node.id, label: String(node.label || node.type || 'Other'), name: String(node.name || node.label || node.id), properties: node.properties || {},
    }));
    const ids = new Set(nodes.map((node) => node.id));
    const edges = ((incident.graph_context?.edges || []) as GraphEdge[]).filter((edge) => ids.has(edge.source) && ids.has(edge.target)).map((edge) => ({
      source: edge.source, target: edge.target, relation: edge.relation, properties: edge.properties || {},
    }));
    return { nodes, edges };
  }

  // Backward-compatible graph for older incident records: derive only from fields/evidence
  // actually retained on that exact incident. Never infer actors, campaigns or compromise.
  const nodes: ViewNode[] = [];
  const edges: ViewEdge[] = [];
  const addNode = (node: ViewNode) => { if (!nodes.some((item) => item.id === node.id)) nodes.push(node); };
  const addEdge = (edge: ViewEdge) => { if (!edges.some((item) => item.source === edge.source && item.target === edge.target && item.relation === edge.relation)) edges.push(edge); };
  const emailId = stableId('email', incident.source_message_id || incident.incident_id);
  addNode({ id: emailId, label: 'Email', name: incident.subject || incident.title || 'Investigated email', properties: {
    incident_id: incident.incident_id, message_id: incident.source_message_id || 'Not recorded', sender: incident.sender,
    recipient: incident.recipient, verdict: incident.verdict || 'INCONCLUSIVE', source: 'Incident record', status: 'OBSERVED',
  }});
  const sender = (incident.sender || '').trim();
  if (sender && sender.toLowerCase() !== 'unknown') {
    const senderId = stableId('sender', sender);
    addNode({ id: senderId, label: 'Sender', name: sender, properties: { source: 'Incident sender field', status: 'OBSERVED' } });
    addEdge({ source: senderId, target: emailId, relation: 'SENT', properties: { source: 'Incident sender field', status: 'OBSERVED' } });
    const domain = sender.includes('@') ? sender.split('@').pop() || '' : '';
    if (domain) {
      const domainId = stableId('domain', domain);
      addNode({ id: domainId, label: 'Domain', name: domain, properties: { source: 'Parsed sender address', status: 'OBSERVED' } });
      addEdge({ source: senderId, target: domainId, relation: 'USES_DOMAIN', properties: { source: 'Parsed sender address', status: 'OBSERVED' } });
    }
  }
  const recipient = (incident.target_identity || incident.recipient || '').trim();
  if (recipient && recipient.toLowerCase() !== 'unknown') {
    const recipientId = stableId('recipient', recipient);
    addNode({ id: recipientId, label: 'Recipient', name: recipient, properties: { source: 'Incident recipient field', status: 'OBSERVED' } });
    addEdge({ source: emailId, target: recipientId, relation: 'ADDRESSED_TO', properties: { source: 'Incident recipient field', status: 'OBSERVED' } });
  }
  const replyTo = (incident.reply_to || '').trim();
  if (replyTo) {
    const replyId = stableId('reply-to', replyTo);
    addNode({ id: replyId, label: 'Reply-To', name: replyTo, properties: { source: 'Reply-To header', status: 'OBSERVED' } });
    addEdge({ source: emailId, target: replyId, relation: 'REPLY_DESTINATION', properties: { source: 'Reply-To header', status: 'OBSERVED' } });
  }
  (incident.evidence_items || []).forEach((item) => {
    const type = String(item.type || '').toUpperCase();
    const value = String(item.value || '').trim();
    if (!value || ['MIME_HEADER', 'AUTHENTICATION'].includes(type)) return;
    if (type.includes('URL') || type.includes('LINK')) {
      const url = String(item.metadata?.url || value);
      const urlId = stableId('url', url);
      addNode({ id: urlId, label: 'URL', name: url, properties: { evidence_id: item.evidence_id, source: item.source, confidence: item.confidence, status: item.status, timestamp: item.timestamp, ...item.metadata } });
      addEdge({ source: emailId, target: urlId, relation: 'CONTAINS_LINK', properties: { evidence_id: item.evidence_id, source: item.source, status: item.status } });
      const domain = String(item.metadata?.domain || (() => { try { return new URL(url).hostname; } catch { return ''; } })());
      if (domain) {
        const domainId = stableId('destination-domain', domain);
        addNode({ id: domainId, label: 'Destination Domain', name: domain, properties: { source: 'URL hostname', status: 'OBSERVED' } });
        addEdge({ source: urlId, target: domainId, relation: 'HOSTNAME', properties: { source: 'URL parsing', status: 'OBSERVED' } });
      }
      return;
    }
    if (type.includes('ATTACHMENT')) {
      const filename = String(item.metadata?.filename || item.metadata?.name || value.match(/Attachment ['"]?([^'"]+)/i)?.[1] || value);
      const attachmentId = stableId('attachment', `${incident.incident_id}:${filename}`);
      addNode({ id: attachmentId, label: 'Attachment', name: filename, properties: { evidence_id: item.evidence_id, evidence: value, source: item.source, confidence: item.confidence, status: item.status, timestamp: item.timestamp, ...item.metadata } });
      addEdge({ source: emailId, target: attachmentId, relation: 'HAS_ATTACHMENT', properties: { evidence_id: item.evidence_id, source: item.source, status: item.status } });
      return;
    }
    if (type !== 'URL_NORMALIZED') {
      const indicatorId = stableId('indicator', `${incident.incident_id}:${item.evidence_id}`);
      addNode({ id: indicatorId, label: 'Threat Indicator', name: `${type.replace(/_/g, ' ')} · ${value.slice(0, 65)}`, properties: { evidence_id: item.evidence_id, indicator_type: type, value, source: item.source, confidence: item.confidence, status: item.status, timestamp: item.timestamp, ...item.metadata } });
      addEdge({ source: emailId, target: indicatorId, relation: 'HAS_INDICATOR', properties: { evidence_id: item.evidence_id, source: item.source, status: item.status } });
    }
  });
  return { nodes, edges };
}

export function AttackGraphVisualizer({ incident }: Props) {
  const [selectedNodeId, setSelectedNodeId] = React.useState<string | null>(null);
  const [selectedEdge, setSelectedEdge] = React.useState<ViewEdge | null>(null);
  const [search, setSearch] = React.useState('');
  const [zoom, setZoom] = React.useState(1);
  const [visibleTypes, setVisibleTypes] = React.useState<string[]>([]);
  const graph = React.useMemo(() => buildEvidenceGraph(incident || null), [incident]);
  const types = React.useMemo(() => Array.from(new Set(graph.nodes.map((node) => node.label))).sort(), [graph.nodes]);
  const typeKey = types.join('|');
  React.useEffect(() => { setSelectedNodeId(null); setSelectedEdge(null); setVisibleTypes(types); setSearch(''); setZoom(1); }, [incident?.incident_id, typeKey, types]);
  const visibleNodes = graph.nodes.filter((node) => visibleTypes.includes(node.label) && `${node.name} ${node.label} ${node.id}`.toLowerCase().includes(search.toLowerCase()));
  const visibleIds = new Set(visibleNodes.map((node) => node.id));
  const visibleEdges = graph.edges.filter((edge) => visibleIds.has(edge.source) && visibleIds.has(edge.target));
  const selectedNode = graph.nodes.find((node) => node.id === selectedNodeId) || null;
  const selectedEdgeSource = selectedEdge ? graph.nodes.find((node) => node.id === selectedEdge.source) : null;
  const selectedEdgeTarget = selectedEdge ? graph.nodes.find((node) => node.id === selectedEdge.target) : null;
  const columns = ['Sender', 'Domain', 'Email', 'URL', 'Destination Domain', 'Recipient', 'Reply-To', 'Attachment', 'Threat Indicator', 'Identity', 'Other'];
  const positions = new Map<string, { x: number; y: number }>();
  const grouped = new Map<string, ViewNode[]>();
  visibleNodes.forEach((node) => grouped.set(node.label, [...(grouped.get(node.label) || []), node]));
  const activeColumns = columns.filter((label) => grouped.has(label)).concat(types.filter((label) => !columns.includes(label) && grouped.has(label)));
  activeColumns.forEach((label, colIndex) => (grouped.get(label) || []).forEach((node, rowIndex) => positions.set(node.id, { x: 35 + colIndex * 225, y: 58 + rowIndex * 105 })));
  const width = Math.max(760, 70 + activeColumns.length * 225);
  const height = Math.max(260, ...visibleNodes.map((node) => (positions.get(node.id)?.y || 0) + 92));

  if (!incident) return <div className="rounded-xl border border-dashed border-slate-300 bg-white p-10 text-center text-sm text-slate-600">Select an investigated email to inspect its evidence relationships.</div>;

  return <section className="rounded-2xl border border-[#e2e7ef] bg-white shadow-sm overflow-hidden">
    <div className="p-5 border-b border-[#e8ecf2] space-y-3">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <div className="text-[10px] font-bold tracking-[.16em] text-[#64748b] uppercase">Evidence-based email relationship map</div>
          <h3 className="mt-1 text-base font-bold text-[#111827] break-words">{incident.subject || incident.title || 'Investigated email'}</h3>
          <p className="mt-1 text-xs text-[#64748b] break-all">{incident.sender || 'Unknown sender'} → {incident.target_identity || incident.recipient || 'Recipient not recorded'}</p>
          <p className="mt-1 text-[10px] font-mono text-[#94a3b8]">{incident.incident_id} · {incident.verdict || 'INCONCLUSIVE'} · {incident.severity} · {incident.source_message_id ? `Message ${incident.source_message_id}` : 'Message ID not retained'}</p>
        </div>
        <div className="flex gap-2 text-[10px] font-bold">
          <span className="rounded-lg bg-blue-50 text-blue-700 px-2.5 py-1.5">{visibleNodes.length} ENTITIES</span>
          <span className="rounded-lg bg-violet-50 text-violet-700 px-2.5 py-1.5">{visibleEdges.length} LINKS</span>
        </div>
      </div>
      <div className="rounded-lg border border-blue-100 bg-blue-50/70 p-3">
        <div className="text-[11px] font-bold text-blue-950">What this graph shows</div>
        <p className="mt-1 text-[11px] leading-5 text-blue-900">This map connects the sender, email, recipients, extracted links, domains, attachments and evidence indicators that are actually recorded for this investigation. A connection describes a recorded relationship; it does not prove a click, compromise or malicious activity.</p>
        <div className="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-[10px] font-medium text-blue-900">
          <span>{graph.nodes.filter((node) => node.label === 'URL').length} extracted link(s)</span>
          <span>{graph.nodes.filter((node) => node.label === 'Destination Domain').length} destination domain(s)</span>
          <span>{graph.nodes.filter((node) => node.label === 'Attachment').length} attachment(s)</span>
          <span>{graph.nodes.filter((node) => node.label === 'Threat Indicator').length} evidence indicator(s)</span>
        </div>
      </div>
      <div className="flex flex-wrap items-center gap-2">
        <input value={search} onChange={(event) => setSearch(event.target.value)} placeholder="Search sender, URL, attachment, indicator…" aria-label="Search graph entities" className="min-w-[220px] flex-1 rounded-lg border border-[#dce2eb] px-3 py-2 text-xs outline-none focus:border-blue-400" />
        <button type="button" onClick={() => setZoom((value) => Math.min(1.5, value + 0.1))} className="rounded-lg border px-3 py-2 text-xs">Zoom +</button>
        <button type="button" onClick={() => setZoom((value) => Math.max(0.65, value - 0.1))} className="rounded-lg border px-3 py-2 text-xs">Zoom −</button>
        <button type="button" onClick={() => { setZoom(1); setSearch(''); setVisibleTypes(types); setSelectedNodeId(null); setSelectedEdge(null); }} className="rounded-lg border px-3 py-2 text-xs">Reset view</button>
      </div>
      <div className="flex flex-wrap gap-2">
        {types.map((type) => <label key={type} className="inline-flex items-center gap-1.5 rounded-full border border-[#e2e7ef] px-2.5 py-1 text-[10px] text-[#475569] cursor-pointer">
          <input type="checkbox" checked={visibleTypes.includes(type)} onChange={(event) => setVisibleTypes((current) => event.target.checked ? [...current, type] : current.filter((item) => item !== type))} />{type}
        </label>)}
      </div>
    </div>

    {graph.nodes.length === 0 ? <div className="p-10 text-center">
      <div className="text-sm font-semibold text-[#1f2937]">No relationship evidence recorded for this email</div>
      <p className="mx-auto mt-2 max-w-xl text-xs leading-5 text-[#64748b]">This incident does not contain parsed sender, recipient, URL, attachment, or indicator relationships. MailVantas will not invent threat actors, campaigns, assets, or attack paths to fill the graph.</p>
    </div> : <>
      <div className="overflow-auto bg-[#f8fafc] p-3" style={{ maxHeight: 590 }}>
        <svg width={width * zoom} height={height * zoom} viewBox={`0 0 ${width} ${height}`} role="img" aria-label={`Evidence graph for ${incident.incident_id}`}>
          <defs><marker id="mv-arrow" markerWidth="7" markerHeight="7" refX="6" refY="3" orient="auto"><path d="M0 0 L6 3 L0 6" fill="#94a3b8" /></marker></defs>
          {visibleEdges.map((edge, index) => {
            const a = positions.get(edge.source); const b = positions.get(edge.target); if (!a || !b) return null;
            const x1 = a.x + 174; const y1 = a.y + 34; const x2 = b.x; const y2 = b.y + 34; const midX = (x1 + x2) / 2; const midY = (y1 + y2) / 2 - 8;
            const active = selectedEdge?.source === edge.source && selectedEdge?.target === edge.target && selectedEdge?.relation === edge.relation;
            return <g key={`${edge.source}-${edge.target}-${edge.relation}-${index}`} onClick={() => { setSelectedEdge(edge); setSelectedNodeId(null); }} onKeyDown={(event) => { if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); setSelectedEdge(edge); setSelectedNodeId(null); } }} role="button" tabIndex={0} aria-label={`${relationLabel(edge.relation)}: ${graph.nodes.find((node) => node.id === edge.source)?.name || edge.source} to ${graph.nodes.find((node) => node.id === edge.target)?.name || edge.target}`} className="cursor-pointer">
              <title>{relationLabel(edge.relation)}. Select to inspect the recorded relationship.</title>
              <path d={`M${x1} ${y1} C${midX} ${y1}, ${midX} ${y2}, ${x2} ${y2}`} fill="none" stroke={active ? '#2563eb' : '#94a3b8'} strokeWidth={active ? 3 : 1.7} markerEnd="url(#mv-arrow)" />
              <text x={midX} y={midY} fontSize="9" textAnchor="middle" fill="#334155" paintOrder="stroke" stroke="#f8fafc" strokeWidth="4">{relationLabel(edge.relation)}</text>
            </g>;
          })}
          {visibleNodes.map((node) => {
            const pos = positions.get(node.id); if (!pos) return null;
            const color = COLORS[node.label] || COLORS.Other; const active = selectedNodeId === node.id;
            return <g key={node.id} transform={`translate(${pos.x},${pos.y})`} onClick={() => { setSelectedNodeId(node.id); setSelectedEdge(null); }} onKeyDown={(event) => { if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); setSelectedNodeId(node.id); setSelectedEdge(null); } }} role="button" tabIndex={0} aria-label={`Inspect ${node.label}: ${node.name}`} className="cursor-pointer">
              <title>{nodeExplanation(node.label)} Select to inspect the recorded properties.</title>
              <rect width="174" height="68" rx="10" fill="#fff" stroke={color} strokeWidth={active ? 3 : 1.5} />
              <rect width="5" height="68" rx="2" fill={color} />
              <text x="13" y="20" fill={color} fontSize="9" fontWeight="700">{node.label.toUpperCase()}</text>
              <text x="13" y="39" fill="#111827" fontSize="10" fontWeight="600">{node.name.length > 23 ? `${node.name.slice(0, 21)}…` : node.name}</text>
              <text x="13" y="55" fill="#94a3b8" fontSize="8">{String(node.properties.status || 'OBSERVED')}</text>
            </g>;
          })}
        </svg>
      </div>
      <div className="grid grid-cols-1 xl:grid-cols-[minmax(0,1fr)_320px] border-t border-[#e8ecf2]">
        <div className="p-4">
          <div className="text-[10px] font-bold uppercase tracking-wider text-[#64748b] mb-2">Entity legend</div>
          <div className="flex flex-wrap gap-x-4 gap-y-2">{types.map((type) => <span key={type} className="inline-flex items-center gap-1.5 text-[10px] text-[#64748b]"><i className="w-2.5 h-2.5 rounded-sm" style={{ background: COLORS[type] || COLORS.Other }} />{type}</span>)}</div>
          <p className="mt-3 text-[10px] leading-5 text-[#64748b]"><strong>How to read it:</strong> Follow the arrows from one recorded entity to another. Select a box to inspect the entity, or select a line to inspect why that relationship is present. The graph shows message structure and retained evidence—not proof that a recipient clicked a URL, opened an attachment, or that an account was compromised.</p>
        </div>
        <aside className="border-t xl:border-t-0 xl:border-l border-[#e8ecf2] p-4 bg-[#fbfcfe]">
          {selectedNode ? <>
            <div className="text-[10px] font-bold uppercase tracking-wider text-[#64748b]">Selected entity</div>
            <div className="mt-1 text-sm font-bold text-[#111827] break-all">{selectedNode.name}</div>
            <span className="inline-block mt-1 rounded-full px-2 py-1 text-[9px] font-bold" style={{ color: COLORS[selectedNode.label] || COLORS.Other, background: '#eef2f7' }}>{selectedNode.label}</span>
            <p className="mt-2 text-[10px] leading-5 text-[#64748b]">{nodeExplanation(selectedNode.label)}</p>
            <div className="mt-3 space-y-2">{Object.entries(selectedNode.properties).filter(([, value]) => value !== undefined && value !== null && value !== '').map(([key, value]) => <div key={key}><div className="text-[9px] uppercase text-[#94a3b8]">{key.replace(/_/g, ' ')}</div><div className="text-[10px] text-[#334155] break-all">{typeof value === 'object' ? JSON.stringify(value) : String(value)}</div></div>)}</div>
          </> : selectedEdge && selectedEdgeSource && selectedEdgeTarget ? <>
            <div className="text-[10px] font-bold uppercase tracking-wider text-[#64748b]">Selected relationship</div>
            <div className="mt-2 text-xs font-bold text-[#111827]">{selectedEdgeSource.name}</div>
            <div className="my-1 text-[10px] font-bold text-blue-700">↓ {relationLabel(selectedEdge.relation)}</div>
            <p className="mt-2 text-[10px] leading-5 text-[#64748b]">This connection is included because the investigation recorded the relationship below. Review its source and status before treating it as a threat finding.</p>
            <div className="text-xs font-bold text-[#111827]">{selectedEdgeTarget.name}</div>
            <div className="mt-3 space-y-2">{Object.entries(selectedEdge.properties).map(([key, value]) => <div key={key}><div className="text-[9px] uppercase text-[#94a3b8]">{key.replace(/_/g, ' ')}</div><div className="text-[10px] text-[#334155] break-all">{typeof value === 'object' ? JSON.stringify(value) : String(value)}</div></div>)}</div>
          </> : <div className="text-xs leading-5 text-[#64748b]">Select a node to inspect its metadata and evidence, or select a connection to see why the relationship is shown.</div>}
        </aside>
      </div>
    </>}
    {(incident.events?.length || incident.evidence_items?.length) ? <div className="border-t border-[#e8ecf2] p-4 bg-[#fbfcfe]">
      <div className="text-[10px] font-bold uppercase tracking-wider text-[#64748b]">Recorded investigation timeline</div>
      <p className="mt-1 text-[10px] text-[#94a3b8]">Events and evidence timestamps recorded for this incident. Select an item to highlight its linked evidence entity when available.</p>
      <div className="mt-3 flex gap-2 overflow-x-auto pb-2">
        {[...(incident.events || []).map((event) => ({ id: event.event_id, timestamp: event.timestamp, title: event.message || event.event_type, evidence_ids: event.evidence_ids || [], source: event.actor || event.tool || 'Investigation event' })), ...(incident.evidence_items || []).map((item) => ({ id: item.evidence_id, timestamp: item.timestamp, title: `${item.type}: ${item.value}`, evidence_ids: [item.evidence_id], source: item.source }))]
          .filter((item) => Boolean(item.timestamp)).sort((a, b) => String(a.timestamp).localeCompare(String(b.timestamp))).slice(0, 40).map((item) => {
            const linked = graph.nodes.find((node) => {
              const ids = node.properties.evidence_ids;
              return Array.isArray(ids) ? item.evidence_ids.some((id) => ids.includes(id)) : item.evidence_ids.includes(String(node.properties.evidence_id || ''));
            });
            return <button type="button" key={item.id} onClick={() => { if (linked) { setSelectedNodeId(linked.id); setSelectedEdge(null); } }} className="min-w-[190px] max-w-[230px] rounded-lg border border-[#e2e7ef] bg-white p-3 text-left hover:border-blue-300">
              <div className="text-[9px] font-mono text-[#94a3b8]">{new Date(item.timestamp).toLocaleString()}</div>
              <div className="mt-1 text-[10px] font-semibold text-[#334155] line-clamp-3">{item.title}</div>
              <div className="mt-1 text-[9px] text-[#64748b]">{item.source}{linked ? ' · linked entity' : ' · event record'}</div>
            </button>;
          })}
      </div>
    </div> : null}
    <div className="grid grid-cols-2 md:grid-cols-4 gap-2 p-4 border-t border-[#e8ecf2] bg-white">
      <div className="rounded-lg bg-[#f8fafc] p-3"><div className="text-[9px] uppercase text-[#94a3b8]">Verdict</div><div className="mt-1 text-xs font-bold text-[#334155]">{incident.verdict || 'Inconclusive'}</div></div>
      <div className="rounded-lg bg-[#f8fafc] p-3"><div className="text-[9px] uppercase text-[#94a3b8]">Risk score</div><div className="mt-1 text-xs font-bold text-[#334155]">{Number.isFinite(incident.overall_risk_score) ? `${incident.overall_risk_score}/100` : 'Not recorded'}</div></div>
      <div className="rounded-lg bg-[#f8fafc] p-3"><div className="text-[9px] uppercase text-[#94a3b8]">Evidence items</div><div className="mt-1 text-xs font-bold text-[#334155]">{incident.evidence_items?.length || 0}</div></div>
      <div className="rounded-lg bg-[#f8fafc] p-3"><div className="text-[9px] uppercase text-[#94a3b8]">Interaction</div><div className="mt-1 text-xs font-bold text-[#334155]">{incident.interaction_required || 'Not recorded'}</div></div>
    </div>
  </section>;
}
